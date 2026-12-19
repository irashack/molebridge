//go:build linux

package confine

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Path is a path the confined process may use, with what it may do there.
type Path struct {
	Path string
	// Write lets it create, replace, write and remove regular files in a
	// directory, besides reading them. Otherwise it may only read files (and
	// list a directory).
	Write bool
	// Exec lets it execute the file (the program the caller executes next),
	// or the files in the directory.
	Exec bool
}

// Libraries are the directories a dynamically linked program's loader and
// shared libraries come from, to allow with Exec beside the program: public
// files. A static program needs none, and missing ones get no rule.
func Libraries() []Path {
	var paths []Path
	for _, d := range []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64"} {
		paths = append(paths, Path{Path: d, Exec: true})
	}
	return paths
}

// Report says what Thread put in place.
type Report struct {
	// ABI is the Landlock ABI applied, 0 when Landlock is off.
	ABI int
	// Off says why Landlock is off ("" when it is on).
	Off string
	// NoTCP: the thread may neither connect nor bind TCP sockets (ABI 4).
	NoTCP bool
	// Scoped: no signals to processes outside the domain and no abstract
	// UNIX sockets outside it (ABI 6).
	Scoped bool
	// UnixPaths: no connections to pathname UNIX sockets outside the allowed
	// paths (ABI 9).
	UnixPaths bool
	// Skipped are the allowed paths that didn't exist, so got no rule.
	Skipped []string
}

// String is the report on one line, for a log.
func (r Report) String() string {
	if r.ABI == 0 {
		return "no capabilities, no new privileges; Landlock off (" + r.Off + "): files limited by the user's permissions only"
	}
	parts := []string{fmt.Sprintf("no capabilities, no new privileges, Landlock ABI %d: files limited to the allowed paths", r.ABI)}
	if r.NoTCP {
		parts = append(parts, "no TCP of its own")
	}
	if r.Scoped {
		parts = append(parts, "no signals outside")
	}
	if r.UnixPaths {
		parts = append(parts, "no UNIX sockets outside")
	}
	return strings.Join(parts, ", ")
}

// Landlock's access rights (docs.kernel.org/userspace-api/landlock.html).
const (
	fsV1 = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_DIR | unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_DIR | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK | unix.LANDLOCK_ACCESS_FS_MAKE_FIFO | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM
	fileRights = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE | unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	resolveUnix = 0x10000 // LANDLOCK_ACCESS_FS_RESOLVE_UNIX, ABI 9
)

// handledFS is every filesystem right the ABI knows.
func handledFS(abi int) uint64 {
	fs := uint64(fsV1)
	if abi >= 2 {
		fs |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if abi >= 9 {
		fs |= resolveUnix
	}
	return fs
}

// rulesetAttr is struct landlock_ruleset_attr up to scoped, the members an
// ABI up to 9 reads.
type rulesetAttr struct {
	fs, net, scoped uint64
}

// attrSize is the size of the ruleset attributes the ABI reads.
func attrSize(abi int) uintptr {
	switch {
	case abi >= 6:
		return 24
	case abi >= 4:
		return 16
	}
	return 8
}

// pathBeneath is struct landlock_path_beneath_attr (packed: 12 bytes).
type pathBeneath struct {
	allowed uint64
	fd      int32
}

// ABI is the running kernel's Landlock ABI, or an error saying why there is
// none.
func ABI() (int, error) {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		switch errno {
		case unix.ENOSYS:
			return 0, errors.New("the kernel has no Landlock")
		case unix.EOPNOTSUPP:
			return 0, errors.New("this kernel has Landlock turned off")
		case unix.EPERM:
			return 0, errors.New("the container's seccomp policy refuses Landlock")
		}
		return 0, fmt.Errorf("landlock_create_ruleset: %v", errno)
	}
	return int(v), nil
}

// Thread confines the calling OS thread; the caller must have locked it
// (runtime.LockOSThread) and must execute the next program from it. The
// capabilities and no_new_privs are always applied, and an error from them
// is returned; Landlock is applied when the kernel has it, and the report
// says whether it did.
func Thread(paths []Path) (Report, error) {
	var r Report
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return r, fmt.Errorf("no_new_privs: %w", err)
	}
	if err := landlock(paths, &r); err != nil {
		return r, err
	}
	if err := dropCapabilities(); err != nil {
		return r, err
	}
	return r, nil
}

func landlock(paths []Path, r *Report) error {
	abi, err := ABI()
	if err != nil {
		r.Off = err.Error()
		return nil
	}
	attr := rulesetAttr{fs: handledFS(abi)}
	if abi >= 4 {
		attr.net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if abi >= 6 {
		attr.scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), attrSize(abi), 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %v", errno)
	}
	defer unix.Close(int(fd))
	for _, p := range paths {
		if err := addPath(int(fd), p, attr.fs); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				r.Skipped = append(r.Skipped, p.Path)
				continue
			}
			return err
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %v", errno)
	}
	r.ABI, r.NoTCP, r.Scoped, r.UnixPaths = abi, abi >= 4, abi >= 6, abi >= 9
	return nil
}

func addPath(ruleset int, p Path, handled uint64) error {
	f, err := os.OpenFile(p.Path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	allowed := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE)
	if info.IsDir() {
		allowed |= unix.LANDLOCK_ACCESS_FS_READ_DIR
		if p.Exec {
			allowed |= unix.LANDLOCK_ACCESS_FS_EXECUTE
		}
		if p.Write {
			allowed |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_MAKE_REG |
				unix.LANDLOCK_ACCESS_FS_REMOVE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
		}
	} else {
		if p.Write {
			allowed |= unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_TRUNCATE
		}
		if p.Exec {
			allowed |= unix.LANDLOCK_ACCESS_FS_EXECUTE
		}
		allowed &= fileRights
	}
	rule := pathBeneath{allowed: allowed & handled, fd: int32(f.Fd())}
	_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH,
		uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_add_rule %s: %v", p.Path, errno)
	}
	return nil
}

// dropCapabilities empties the thread's ambient, effective, permitted and
// inheritable sets. Dropping one's own capabilities needs none.
func dropCapabilities() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("clear the ambient capabilities: %w", err)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("drop the capabilities: %w", err)
	}
	return nil
}

// Check verifies, in the confined process, that the calling thread holds no
// capability in any set and has no_new_privs. It reads nothing from the
// filesystem.
func Check() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("read the capabilities: %w", err)
	}
	for _, d := range data {
		if d.Effective != 0 || d.Permitted != 0 || d.Inheritable != 0 {
			return errors.New("the process still holds capabilities")
		}
	}
	for c := 0; c <= unix.CAP_LAST_CAP; c++ {
		if on, err := unix.PrctlRetInt(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_IS_SET, uintptr(c), 0, 0); err == nil && on != 0 {
			return errors.New("the process still holds an ambient capability")
		}
	}
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("read no_new_privs: %w", err)
	}
	if nnp != 1 {
		return errors.New("no_new_privs is not set")
	}
	return nil
}
