//go:build linux

package tunneldial

import (
	"errors"

	"github.com/irashack/molebridge/internal/rtnl"
)

// LinkKind is the kind of the interface named name in the calling thread's
// network namespace ("wireguard", "veth", ...; "" for a device with none,
// such as a physical one), read over netlink with no capability. A missing
// interface is an error saying so.
func LinkKind(name string) (string, error) {
	l, err := rtnl.LookupLink(name)
	if rtnl.IsNotExist(err) {
		return "", errors.New("no such interface")
	}
	if err != nil {
		return "", err
	}
	return l.Kind, nil
}
