package mullvadpq

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// fakeService answers RegisterPeerV1 the way the proto says the server does:
// one ciphertext per KEM key, encapsulated to that key. It records the shared
// secret so the test can check the client's PSK.
type fakeService struct {
	t       *testing.T
	secret  []byte
	got     Request
	status  string
	ctLimit int
}

func parseRequest(b []byte) (Request, error) {
	var r Request
	err := fields(b, func(field int, v []byte) error {
		switch field {
		case 1:
			copy(r.ParentPubkey[:], v)
		case 2:
			copy(r.EphemeralPubkey[:], v)
		case 3:
			return fields(v, func(field int, kb []byte) error {
				var k KEMPubkey
				err := fields(kb, func(field int, v []byte) error {
					if field == 1 {
						k.Algorithm = string(v)
					} else if field == 2 {
						k.Key = bytes.Clone(v)
					}
					return nil
				})
				r.KEMs = append(r.KEMs, k)
				return err
			})
		}
		return nil
	})
	return r, err
}

func (s *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != MethodPath || r.Header.Get("content-type") != "application/grpc" {
		s.t.Errorf("unexpected request %s %q", r.URL.Path, r.Header.Get("content-type"))
	}
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("content-type", "application/grpc")
	w.Header().Set("Trailer", "grpc-status, grpc-message")
	if s.status != "" {
		w.WriteHeader(http.StatusOK)
		w.Header().Set("grpc-status", s.status)
		w.Header().Set("grpc-message", "refused")
		return
	}
	req, err := parseRequest(body[5:])
	if err != nil {
		s.t.Fatal(err)
	}
	s.got = req
	var cts []byte
	for _, k := range req.KEMs {
		if k.Algorithm != AlgMLKEM1024 {
			s.t.Errorf("algorithm %q", k.Algorithm)
		}
		ek, err := mlkem.NewEncapsulationKey1024(k.Key)
		if err != nil {
			s.t.Fatal(err)
		}
		secret, ct := ek.Encapsulate()
		s.secret = secret
		cts = appendBytes(cts, 1, ct)
	}
	// daita (2) first, to check the client skips fields it doesn't use.
	var resp []byte
	resp = appendBytes(resp, 2, []byte{0x0a, 0x01, 'x'})
	resp = appendBytes(resp, 1, cts)
	w.WriteHeader(http.StatusOK)
	w.Write(grpcFrame(resp))
	w.Header().Set("grpc-status", "0")
}

func serve(t *testing.T, h http.Handler) Dialer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := &http2.Server{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(c, &http2.ServeConnOpts{Handler: h})
		}
	}()
	return func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
}

func TestNegotiate(t *testing.T) {
	svc := &fakeService{t: t}
	dial := serve(t, svc)
	var parent, eph [32]byte
	parent[0], eph[0] = 1, 2
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := Negotiate(ctx, dial, DefaultAddress, parent, eph)
	if err != nil {
		t.Fatal(err)
	}
	if svc.got.ParentPubkey != parent || svc.got.EphemeralPubkey != eph {
		t.Fatal("public keys not sent as given")
	}
	if len(svc.got.KEMs) != 1 || len(svc.got.KEMs[0].Key) != mlkem.EncapsulationKeySize1024 {
		t.Fatalf("KEM keys %+v", len(svc.got.KEMs))
	}
	if !bytes.Equal(r.PSK[:], svc.secret) {
		t.Fatal("PSK is not the shared secret")
	}
	// 1568-byte key, two 32-byte WireGuard keys, framing; 1568-byte ciphertext back.
	if r.Sent < 1568+64 || r.Sent > 1568+64+32 || r.Received < 1568 {
		t.Fatalf("sizes sent %d received %d", r.Sent, r.Received)
	}
}

func TestNegotiateRefused(t *testing.T) {
	dial := serve(t, &fakeService{t: t, status: "3"})
	_, err := Negotiate(context.Background(), dial, DefaultAddress, [32]byte{}, [32]byte{})
	if err == nil || !strings.Contains(err.Error(), `grpc-status "3"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestMarshalFieldNumbers(t *testing.T) {
	b := Request{KEMs: []KEMPubkey{{Algorithm: "A", Key: []byte{9}}}}.Marshal()
	// 0x0a 32 <parent>, 0x12 32 <ephemeral>, 0x1a len { 0x0a len { 0x0a 1 'A' 0x12 1 9 } }
	want := append([]byte{0x0a, 32}, make([]byte, 32)...)
	want = append(want, 0x12, 32)
	want = append(want, make([]byte, 32)...)
	want = append(want, 0x1a, 8, 0x0a, 6, 0x0a, 1, 'A', 0x12, 1, 9)
	if !bytes.Equal(b, want) {
		t.Fatalf("got % x", b)
	}
	if binary.BigEndian.Uint32(grpcFrame(b)[1:5]) != uint32(len(b)) {
		t.Fatal("frame length")
	}
}
