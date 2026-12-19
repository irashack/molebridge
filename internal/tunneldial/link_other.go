//go:build !linux

package tunneldial

import "errors"

// LinkKind fails: an interface's kind is read over Linux's netlink only.
func LinkKind(string) (string, error) {
	return "", errors.New("reading an interface's kind is supported on Linux only")
}
