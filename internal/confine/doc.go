// Package confine narrows what a process may do once it has started, for a
// child that handles untrusted input on a privileged process's behalf (the
// exchange client, `molebridge exit --exchange`, #4242 item 4).
//
// Thread applies, to the calling OS thread only: no new privileges
// (PR_SET_NO_NEW_PRIVS), a Landlock domain that allows only the listed paths
// and no TCP of the thread's own, and empty capability sets. The caller then
// executes a program from that thread (syscall.Exec), so the whole new
// process starts with all three: Landlock domains and no_new_privs are
// inherited across execve, and with no_new_privs a uid 0 process gains no
// capability there. Check verifies them in the new process.
//
// Landlock needs Linux 5.13 and a seccomp policy that lets its system calls
// through; without it Thread still drops the capabilities and sets
// no_new_privs, and Report says Landlock is off and why.
package confine
