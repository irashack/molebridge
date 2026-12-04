// Command mullvad-pq-spike is a THROWAWAY SPIKE (homelab-ops #5403,
// molebridge#195), never merged or released. Run inside the network namespace
// of a classical Mullvad WireGuard tunnel (one peer, no PSK), it negotiates a
// post-quantum PSK with Mullvad's ephemeral peer service using ML-KEM-1024
// alone and, with -apply, switches the interface to the ephemeral key and PSK
// and waits for a fresh handshake.
//
// It prints no key or PSK. Exit status: 0 success, 1 failure, 2 usage.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/irashack/molebridge/internal/mullvadpq"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	iface := flag.String("wg-interface", "", "the classical Mullvad WireGuard interface (required)")
	address := flag.String("address", mullvadpq.DefaultAddress, "the ephemeral peer service")
	apply := flag.Bool("apply", false, "switch the interface to the ephemeral key and PSK, then wait for a handshake")
	timeout := flag.Duration("timeout", 10*time.Second, "deadline for the exchange")
	flag.Parse()
	if *iface == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*iface, *address, *apply, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, "mullvad-pq-spike: FAIL:", err)
		os.Exit(1)
	}
}

func run(iface, address string, apply bool, timeout time.Duration) error {
	wg, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wg.Close()
	dev, err := wg.Device(iface)
	if err != nil {
		return err
	}
	if len(dev.Peers) != 1 {
		return fmt.Errorf("%s has %d peers; the spike handles exactly one", iface, len(dev.Peers))
	}
	peer := dev.Peers[0]
	if peer.PresharedKey != (wgtypes.Key{}) {
		return fmt.Errorf("%s's peer already has a PSK (already upgraded?)", iface)
	}
	eph, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	res, err := mullvadpq.Negotiate(ctx, mullvadpq.TunnelDialer(iface), address,
		dev.PrivateKey.PublicKey(), eph.PublicKey())
	if err != nil {
		return err
	}
	fmt.Printf("negotiated: kem=%s sent=%dB received=%dB exchange=%s (PSK not printed)\n",
		mullvadpq.AlgMLKEM1024, res.Sent, res.Received, res.Duration.Round(time.Millisecond))
	if !apply {
		fmt.Println("not applied (-apply not given); the interface still uses its device key")
		return nil
	}
	psk := wgtypes.Key(res.PSK)
	switched := time.Now()
	if err := wg.ConfigureDevice(iface, wgtypes.Config{PrivateKey: &eph, Peers: []wgtypes.PeerConfig{{
		PublicKey: peer.PublicKey, UpdateOnly: true, PresharedKey: &psk,
	}}}); err != nil {
		return fmt.Errorf("applying the ephemeral key and PSK: %w", err)
	}
	// Send something through the tunnel so WireGuard initiates a handshake.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		poke(iface, address)
		d, err := wg.Device(iface)
		if err == nil && len(d.Peers) == 1 && d.Peers[0].LastHandshakeTime.After(switched) {
			fmt.Printf("applied: handshake with the ephemeral key and PSK after %s\n",
				d.Peers[0].LastHandshakeTime.Sub(switched).Round(time.Millisecond))
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("no handshake within 20 s of switching to the ephemeral key and PSK (server rejected the PSK?)")
}

func poke(iface, address string) {
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	c, err := mullvadpq.TunnelDialer(iface)(ctx, address)
	if err == nil {
		c.Close()
	}
}
