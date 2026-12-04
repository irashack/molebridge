// Package mullvadpq is a THROWAWAY SPIKE (homelab-ops #5403, molebridge#195):
// a clean-room client for Mullvad's quantum-resistant tunnel exchange, the
// ephemeral peer service on 10.64.0.1:1337 inside a classical tunnel.
//
// It is written from the wire format only (the message and field numbers of
// Mullvad's ephemeralpeer.proto and the PSK rule in its comments), with no
// code from mullvad/wgephemeralpeer (GPL-3.0). It is not merged, not released
// and not wired into the exit.
//
// The exchange: one gRPC unary call, /ephemeralpeer.EphemeralPeer/RegisterPeerV1,
// over plaintext HTTP/2 (h2c with prior knowledge). The request carries the
// device's WireGuard public key, a fresh ephemeral WireGuard public key and one
// or more KEM public keys; the response carries one ciphertext per key, in
// order. The PSK is the XOR of the 32-byte shared secrets. The client then
// reconfigures the peer with the ephemeral private key and the PSK.
//
// Only ML-KEM-1024 (Go's crypto/mlkem) is offered: Mullvad's own clients send
// ML-KEM-1024 + HQC-256, but no Go HQC implementation matches the HQC-256
// version Mullvad's server expects, and the proto says algorithms may appear
// alone. Whether the server accepts ML-KEM-1024 alone is what the live test
// answers.
package mullvadpq

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
)

// DefaultAddress is the ephemeral peer service, reachable only inside a
// classical Mullvad tunnel.
const DefaultAddress = "10.64.0.1:1337"

// MethodPath is the gRPC method.
const MethodPath = "/ephemeralpeer.EphemeralPeer/RegisterPeerV1"

// AlgMLKEM1024 is the name the service knows ML-KEM-1024 by.
const AlgMLKEM1024 = "ML-KEM-1024"

// configMSS is the TCP MSS Mullvad's own client uses for this exchange
// (MTU 576 minus 20 for IPv4 and 60 for TCP options), so the ~1.6 KB of keys
// never needs fragmenting under a small tunnel MTU.
const configMSS = 496

// Request is what RegisterPeerV1 sends.
type Request struct {
	ParentPubkey    [32]byte
	EphemeralPubkey [32]byte
	KEMs            []KEMPubkey
}

// KEMPubkey is one KemPubkeyV1.
type KEMPubkey struct {
	Algorithm string
	Key       []byte
}

// --- protobuf, by hand: only length-delimited fields are used ---------------

func appendTag(b []byte, field int, wire byte) []byte {
	return binary.AppendUvarint(b, uint64(field)<<3|uint64(wire))
}

func appendBytes(b []byte, field int, v []byte) []byte {
	b = appendTag(b, field, 2)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

// Marshal encodes EphemeralPeerRequestV1:
//
//	1 wg_parent_pubkey bytes, 2 wg_ephemeral_peer_pubkey bytes,
//	3 post_quantum PostQuantumRequestV1 { 1 repeated KemPubkeyV1 { 1 algorithm_name, 2 key_data } }
func (r Request) Marshal() []byte {
	var pq []byte
	for _, k := range r.KEMs {
		var kb []byte
		kb = appendBytes(kb, 1, []byte(k.Algorithm))
		kb = appendBytes(kb, 2, k.Key)
		pq = appendBytes(pq, 1, kb)
	}
	var b []byte
	b = appendBytes(b, 1, r.ParentPubkey[:])
	b = appendBytes(b, 2, r.EphemeralPubkey[:])
	if len(r.KEMs) > 0 {
		b = appendBytes(b, 3, pq)
	}
	return b
}

// fields walks one protobuf message, calling f for each length-delimited
// field and skipping varint, fixed32 and fixed64 ones.
func fields(b []byte, f func(field int, v []byte) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return errors.New("protobuf: bad tag")
		}
		b = b[n:]
		field, wire := int(tag>>3), byte(tag&7)
		switch wire {
		case 0:
			_, n = binary.Uvarint(b)
			if n <= 0 {
				return errors.New("protobuf: bad varint")
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return errors.New("protobuf: short fixed64")
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return errors.New("protobuf: short fixed32")
			}
			b = b[4:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return errors.New("protobuf: bad length")
			}
			if err := f(field, b[n:n+int(l)]); err != nil {
				return err
			}
			b = b[n+int(l):]
		default:
			return fmt.Errorf("protobuf: wire type %d", wire)
		}
	}
	return nil
}

// UnmarshalCiphertexts decodes EphemeralPeerResponseV1's
// post_quantum (1) PostQuantumResponseV1 { 1 repeated bytes ciphertexts }.
func UnmarshalCiphertexts(b []byte) ([][]byte, error) {
	var out [][]byte
	err := fields(b, func(field int, v []byte) error {
		if field != 1 {
			return nil // daita (2) and anything newer
		}
		return fields(v, func(field int, c []byte) error {
			if field == 1 {
				out = append(out, bytes.Clone(c))
			}
			return nil
		})
	})
	return out, err
}

// --- gRPC over h2c -----------------------------------------------------------

// Dialer opens the TCP connection to the service. Tests substitute a local one.
type Dialer func(ctx context.Context, address string) (net.Conn, error)

// TunnelDialer dials with Mullvad's small MSS. bindDevice, when set, binds the
// socket to the tunnel interface (SO_BINDTODEVICE) so the exchange cannot
// leave any other way.
func TunnelDialer(bindDevice string) Dialer {
	return func(ctx context.Context, address string) (net.Conn, error) {
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				if serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, configMSS); serr != nil {
					return
				}
				if bindDevice != "" {
					serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, bindDevice)
				}
			})
			if err != nil {
				return err
			}
			return serr
		}}
		return d.DialContext(ctx, "tcp4", address)
	}
}

// grpcFrame wraps one message: a zero compression flag and a big-endian length.
func grpcFrame(msg []byte) []byte {
	b := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(b[1:], uint32(len(msg)))
	return append(b, msg...)
}

// Call makes the unary call and returns the response message.
func Call(ctx context.Context, dial Dialer, address string, req []byte) ([]byte, error) {
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return dial(ctx, address)
		},
	}
	defer tr.CloseIdleConnections()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+address+MethodPath, bytes.NewReader(grpcFrame(req)))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("content-type", "application/grpc")
	hreq.Header.Set("te", "trailers")
	resp, err := tr.RoundTrip(hreq)
	if err != nil {
		return nil, fmt.Errorf("RegisterPeerV1: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("RegisterPeerV1: reading response: %w", err)
	}
	status := resp.Trailer.Get("grpc-status")
	if status == "" {
		status = resp.Header.Get("grpc-status") // trailers-only response
	}
	if resp.StatusCode != http.StatusOK || status != "0" {
		msg := resp.Trailer.Get("grpc-message")
		if msg == "" {
			msg = resp.Header.Get("grpc-message")
		}
		code, _ := strconv.Atoi(status)
		return nil, fmt.Errorf("RegisterPeerV1: HTTP %d, grpc-status %q (%d) %q", resp.StatusCode, status, code, msg)
	}
	if len(body) < 5 || body[0] != 0 {
		return nil, errors.New("RegisterPeerV1: no uncompressed message in response")
	}
	n := binary.BigEndian.Uint32(body[1:5])
	if uint64(len(body)-5) < uint64(n) {
		return nil, errors.New("RegisterPeerV1: truncated response")
	}
	return body[5 : 5+n], nil
}

// --- the exchange --------------------------------------------------------------

// Result is a negotiated PSK. Never log it.
type Result struct {
	PSK      [32]byte
	Duration time.Duration
	Sent     int // request bytes
	Received int // response bytes
}

// Negotiate registers ephemeralPub as parentPub's ephemeral peer with an
// ML-KEM-1024 key and returns the PSK.
func Negotiate(ctx context.Context, dial Dialer, address string, parentPub, ephemeralPub [32]byte) (*Result, error) {
	start := time.Now()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	req := Request{ParentPubkey: parentPub, EphemeralPubkey: ephemeralPub,
		KEMs: []KEMPubkey{{Algorithm: AlgMLKEM1024, Key: dk.EncapsulationKey().Bytes()}}}
	msg := req.Marshal()
	resp, err := Call(ctx, dial, address, msg)
	if err != nil {
		return nil, err
	}
	cts, err := UnmarshalCiphertexts(resp)
	if err != nil {
		return nil, err
	}
	if len(cts) != len(req.KEMs) {
		return nil, fmt.Errorf("RegisterPeerV1: %d ciphertexts for %d keys", len(cts), len(req.KEMs))
	}
	secret, err := dk.Decapsulate(cts[0])
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-1024 decapsulation: %w", err)
	}
	r := &Result{Sent: len(msg), Received: len(resp)}
	// PSK = XOR of every 32-byte shared secret; there is one here.
	for i := range r.PSK {
		r.PSK[i] ^= secret[i]
	}
	r.Duration = time.Since(start)
	return r, nil
}
