package exit

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/irashack/molebridge/internal/confine"
)

// exchangeReadPaths are the files the exchange child reads besides its own:
// the system's TLS roots (crypto/x509's Linux locations) and the time zones,
// all public. Missing ones get no rule.
var exchangeReadPaths = []string{
	"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem",
	"/etc/ssl/certs", "/etc/pki/tls/certs", "/usr/share/ca-certificates",
	"/usr/share/zoneinfo", "/etc/localtime",
}

// confineExchange confines the exchange child (#4242 item 4) and executes it
// again, with confinedEnv set to the report; it returns only on a failure.
// The new process holds no capability (the exit's NET_ADMIN, NET_RAW and
// DAC_OVERRIDE are gone), has no_new_privs, and where the kernel has
// Landlock may read only the exit's published files (state/applier), its
// own program, its CA file, the system's TLS roots and the time zones, may
// write only its request directory (state/panel), and opens no TCP socket of
// its own. It still runs as the exit's user: the exit holds no SETUID or
// SETGID to give it another.
func confineExchange(environ []string, stateDir string, x *ExchangeSettings, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, prefix+"exchange: refusing to run: "+format+"\n", a...)
		return 1
	}
	self, err := os.Executable()
	if err != nil {
		return fail("can't find its own program: %v", err)
	}
	// The request directory must exist for its rule; the client used to make
	// it on its first write.
	panelDir := filepath.Join(stateDir, "panel")
	if err := os.MkdirAll(panelDir, 0o755); err != nil {
		return fail("can't make %s: %v", panelDir, err)
	}
	paths := []confine.Path{
		{Path: self, Exec: true},
		{Path: filepath.Join(stateDir, "applier")},
		{Path: panelDir, Write: true},
	}
	if x.CAFile != "" {
		paths = append(paths, confine.Path{Path: x.CAFile})
	}
	// A build with cgo is linked dynamically: its loader and libraries.
	paths = append(paths, confine.Libraries()...)
	for _, p := range exchangeReadPaths {
		paths = append(paths, confine.Path{Path: p})
	}
	// Confinement is a thread's: this one executes the program again, and
	// the new process starts with it. The thread is never unlocked.
	runtime.LockOSThread()
	report, err := confine.Thread(paths)
	if err != nil {
		return fail("%v", err)
	}
	env := append(append([]string(nil), environ...), confinedEnv+"="+report.String())
	err = syscall.Exec(self, os.Args, env)
	return fail("can't execute itself again: %v", err)
}
