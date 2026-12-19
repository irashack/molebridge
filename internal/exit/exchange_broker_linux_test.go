//go:build linux

package exit

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The broker hands the child connections the supervisor opened, answers
// each request with its own number, and carries a dial's failure as text.
func TestDialBrokerHandsOverConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "hello\n")
			c.Close()
		}
	}()
	var fail atomic.Bool
	child, err := newDialBroker(func(ctx context.Context) (net.Conn, error) {
		if fail.Load() {
			return nil, errors.New("dial tcp 192.0.2.1:8097: connection refused")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := brokerDialerOn(child)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := b.Dial(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(c)
		c.Close()
		if string(got) != "hello\n" {
			t.Fatalf("%q", got)
		}
	}
	fail.Store(true)
	if _, err := b.Dial(context.Background()); err == nil || !strings.Contains(err.Error(), "couldn't connect to the exchange: dial tcp 192.0.2.1:8097: connection refused") {
		t.Fatalf("%v", err)
	}
	// The child's end closed: the supervisor's side ends too.
	b.c.Close()
}

func TestExchangeAddress(t *testing.T) {
	for raw, want := range map[string]string{
		"https://exchange.example.net:8097": "exchange.example.net:8097",
		"https://exchange.example.net":      "exchange.example.net:443",
		"http://192.0.2.7/":                 "192.0.2.7:80",
		"https://[2001:db8::7]:8097/x":      "[2001:db8::7]:8097",
	} {
		if got := exchangeAddress(raw); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}
