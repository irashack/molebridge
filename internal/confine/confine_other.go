//go:build !linux

package confine

import "errors"

// Path is a path the confined process may use (Linux only).
type Path struct {
	Path        string
	Write, Exec bool
}

// Report says what Thread put in place (Linux only).
type Report struct{ ABI int }

func (Report) String() string { return "not confined" }

// Libraries is empty: confinement is Linux only.
func Libraries() []Path { return nil }

var errLinux = errors.New("confinement is supported on Linux only")

// Thread fails: confinement is Linux only.
func Thread([]Path) (Report, error) { return Report{}, errLinux }

// Check fails: confinement is Linux only.
func Check() error { return errLinux }
