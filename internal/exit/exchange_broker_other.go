//go:build !linux

package exit

import (
	"context"
	"errors"
	"net"
	"os"
)

var errBrokerLinux = errors.New("the exchange child is supported on Linux only")

func newDialBroker(func(ctx context.Context) (net.Conn, error)) (*os.File, error) {
	return nil, errBrokerLinux
}

type brokerDialer struct{}

func newBrokerDialer() (*brokerDialer, error) { return nil, errBrokerLinux }

func (*brokerDialer) Dial(context.Context) (net.Conn, error) { return nil, errBrokerLinux }
