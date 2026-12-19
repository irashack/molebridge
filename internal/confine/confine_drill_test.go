//go:build drill && linux

package confine

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The confinement against a real kernel (#4242 item 4): the test binary
// confines one thread, executes itself, and in the new process tries what
// the exchange child may and may not do. Run as root, as CI's drills are, so
// the capabilities it drops are real ones.

const stageEnv = "MOLEBRIDGE_CONFINE_DRILL"

// outcome is what the confined process found.
type outcome struct {
	Check       string // confine.Check's error, "" when it passed
	ReadAllowed string // reading a file in the read-only directory
	WriteRO     string // creating a file in the read-only directory
	ReadSecret  string // reading a file outside every allowed path
	WriteRW     string // creating, renaming and removing in the writable directory
	ConnectTCP  string // a TCP connection of its own to a listener
	SignalOut   string // a signal to a process outside the domain
	Report      string
}

func TestMain(m *testing.M) {
	switch os.Getenv(stageEnv) {
	case "confine":
		stageConfine()
	case "confined":
		stageConfined()
	}
	os.Exit(m.Run())
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// stageConfine confines this thread and executes the test binary again.
func stageConfine() {
	runtime.LockOSThread()
	self, err := os.Executable()
	if err != nil {
		os.Exit(3)
	}
	// The test binary may be linked dynamically (go test with cgo).
	paths := append(Libraries(), Path{Path: self, Exec: true}, Path{Path: os.Getenv("RO")}, Path{Path: os.Getenv("RW"), Write: true})
	r, err := Thread(paths)
	if err != nil {
		os.Stdout.WriteString("thread: " + err.Error())
		os.Exit(4)
	}
	// Getenv takes the first of two equal names, so the stage is replaced,
	// not appended.
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, stageEnv+"=") {
			env = append(env, kv)
		}
	}
	env = append(env, stageEnv+"=confined", "REPORT="+r.String())
	err = syscall.Exec(self, os.Args, env)
	os.Stdout.WriteString("exec: " + err.Error())
	os.Exit(5)
}

func stageConfined() {
	var o outcome
	o.Report = os.Getenv("REPORT")
	o.Check = errText(Check())
	_, err := os.ReadFile(filepath.Join(os.Getenv("RO"), "published.json"))
	o.ReadAllowed = errText(err)
	o.WriteRO = errText(os.WriteFile(filepath.Join(os.Getenv("RO"), "new"), nil, 0o600))
	_, err = os.ReadFile(os.Getenv("SECRET"))
	o.ReadSecret = errText(err)
	rw := os.Getenv("RW")
	err = os.WriteFile(filepath.Join(rw, ".tmp"), []byte("{}"), 0o600)
	if err == nil {
		err = os.Rename(filepath.Join(rw, ".tmp"), filepath.Join(rw, "desired.json"))
	}
	if err == nil {
		err = os.Remove(filepath.Join(rw, "desired.json"))
	}
	o.WriteRW = errText(err)
	c, err := net.DialTimeout("tcp", os.Getenv("LISTENER"), 2*time.Second)
	if err == nil {
		c.Close()
	}
	o.ConnectTCP = errText(err)
	o.SignalOut = errText(unix.Kill(os.Getppid(), 0))
	_ = json.NewEncoder(os.Stdout).Encode(o)
	os.Exit(0)
}

func TestThreadConfinesTheNextProgram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("run as root, as CI's drills are: the drill drops real capabilities")
	}
	abi, err := ABI()
	if err != nil {
		t.Fatalf("no Landlock on the drill's kernel: %v", err)
	}
	dir := t.TempDir()
	ro, rw := filepath.Join(dir, "applier"), filepath.Join(dir, "panel")
	for _, d := range []string{ro, rw} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ro, "published.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A root-owned 0600 file: the process's own user may read it, so only
	// the confinement keeps it out.
	secret := filepath.Join(dir, "tunnel.key")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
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
			c.Close()
		}
	}()

	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), stageEnv+"=confine", "RO="+ro, "RW="+rw, "SECRET="+secret, "LISTENER="+ln.Addr().String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var o outcome
	if err := json.Unmarshal(out, &o); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Logf("Landlock ABI %d; %+v", abi, o)
	denied := func(what, got string) {
		t.Helper()
		if !strings.Contains(got, "permission denied") {
			t.Errorf("%s: want permission denied, got %q", what, got)
		}
	}
	if o.Check != "" {
		t.Errorf("capabilities or no_new_privs: %s", o.Check)
	}
	if o.ReadAllowed != "" || o.WriteRW != "" {
		t.Errorf("an allowed use failed: read %q, write %q", o.ReadAllowed, o.WriteRW)
	}
	denied("writing the read-only directory", o.WriteRO)
	denied("reading the secret", o.ReadSecret)
	if abi >= 4 {
		denied("a TCP connection of its own", o.ConnectTCP)
	}
	if abi >= 6 && !strings.Contains(o.SignalOut, "operation not permitted") {
		t.Errorf("a signal outside the domain: want operation not permitted, got %q", o.SignalOut)
	}
	if !strings.Contains(o.Report, "Landlock ABI") {
		t.Errorf("report %q", o.Report)
	}
}
