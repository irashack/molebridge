//go:build linux

package exit

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The exchange child holds no capability, so it can't mark a socket
// (SO_MARK takes CAP_NET_ADMIN) to send it by the exit's host path. Its
// supervisor opens each connection to the exchange instead, marked, and
// hands the connected socket over a socket pair (SCM_RIGHTS): the child
// asks with a request number, and the supervisor answers with that number
// and the socket, or a reason. The child names no address: the supervisor
// connects only to EXCHANGE_URL's host and port (#4242 item 4).

// brokerReplyLimit bounds an answer: the number, a status byte and a reason.
const brokerReplyLimit = 512

// newDialBroker makes a socket pair and serves the child's requests on the
// supervisor's end with dial until the child's end is closed everywhere. It
// returns the child's end, for proc.Spec.ExtraFiles; the caller closes it
// once the child is started.
func newDialBroker(dial func(ctx context.Context) (net.Conn, error)) (*os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	own := os.NewFile(uintptr(fds[0]), "exchange-broker")
	child := os.NewFile(uintptr(fds[1]), "exchange-broker-child")
	conn, err := net.FileConn(own)
	own.Close()
	if err != nil {
		child.Close()
		return nil, err
	}
	go serveDials(conn.(*net.UnixConn), dial)
	return child, nil
}

// serveDials answers one request at a time, so a child asking in a loop has
// at most one connection being opened.
func serveDials(c *net.UnixConn, dial func(ctx context.Context) (net.Conn, error)) {
	defer c.Close()
	buf := make([]byte, 16)
	for {
		n, err := c.Read(buf)
		if err != nil || n == 0 {
			return
		}
		if n != 4 {
			continue
		}
		reply := append([]byte(nil), buf[:4]...)
		ctx, cancel := context.WithTimeout(context.Background(), brokerDialTimeout)
		up, err := dial(ctx)
		cancel()
		if err != nil {
			reason := err.Error()
			if len(reason) > brokerReplyLimit-5 {
				reason = reason[:brokerReplyLimit-5]
			}
			if _, err := c.Write(append(append(reply, 1), reason...)); err != nil {
				return
			}
			continue
		}
		f, err := fileOf(up)
		up.Close()
		if err != nil {
			if _, err := c.Write(append(append(reply, 1), "the supervisor can't hand the connection over"...)); err != nil {
				return
			}
			continue
		}
		_, _, err = c.WriteMsgUnix(append(reply, 0), unix.UnixRights(int(f.Fd())), nil)
		f.Close()
		if err != nil {
			return
		}
	}
}

// fileOf is a duplicate of a connection's descriptor.
func fileOf(c net.Conn) (*os.File, error) {
	fc, ok := c.(interface{ File() (*os.File, error) })
	if !ok {
		return nil, errors.New("not a socket")
	}
	return fc.File()
}

// brokerDialer is the child's side: Dial asks the supervisor for a
// connection to the exchange.
type brokerDialer struct {
	mu  sync.Mutex
	c   *net.UnixConn
	seq uint32
}

// newBrokerDialer takes the child's descriptor 3.
func newBrokerDialer() (*brokerDialer, error) {
	f := os.NewFile(brokerFD, "exchange-broker")
	if f == nil {
		return nil, errors.New("no descriptor 3")
	}
	return brokerDialerOn(f)
}

// brokerDialerOn takes the child's end of the pair; f is closed.
func brokerDialerOn(f *os.File) (*brokerDialer, error) {
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, errors.New("descriptor 3 is not a UNIX socket")
	}
	return &brokerDialer{c: uc}, nil
}

// errBroker says the supervisor didn't answer; it carries no address.
var errBroker = errors.New("no connection from the exit's supervisor")

// Dial returns a connection to the exchange that the supervisor opened.
func (b *brokerDialer) Dial(ctx context.Context) (net.Conn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	req := binary.BigEndian.AppendUint32(nil, b.seq)
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(brokerDialTimeout + 5*time.Second)
	}
	_ = b.c.SetDeadline(deadline)
	defer b.c.SetDeadline(time.Time{})
	if _, err := b.c.Write(req); err != nil {
		return nil, errBroker
	}
	buf := make([]byte, brokerReplyLimit)
	oob := make([]byte, unix.CmsgSpace(4*4))
	for {
		n, oobn, _, _, err := b.c.ReadMsgUnix(buf, oob)
		if err != nil {
			return nil, errBroker
		}
		fds := rightsIn(oob[:oobn])
		if n < 5 || binary.BigEndian.Uint32(buf[:4]) != b.seq {
			// An answer to a request this side gave up on.
			closeAll(fds)
			continue
		}
		if buf[4] != 0 {
			closeAll(fds)
			return nil, errors.New("the exit's supervisor couldn't connect to the exchange: " + string(buf[5:n]))
		}
		if len(fds) != 1 {
			closeAll(fds)
			return nil, errBroker
		}
		f := os.NewFile(uintptr(fds[0]), "exchange")
		conn, err := net.FileConn(f)
		f.Close()
		if err != nil {
			return nil, errBroker
		}
		return conn, nil
	}
}

// rightsIn is the descriptors a control message carries.
func rightsIn(oob []byte) []int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	var fds []int
	for _, m := range msgs {
		if got, err := unix.ParseUnixRights(&m); err == nil {
			fds = append(fds, got...)
		}
	}
	return fds
}

func closeAll(fds []int) {
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
}
