// Package memhygiene applies the process-wide protections that every binary
// holding key material or decrypted content wants, once, at boot.
//
// The adversary is another process running as the same OS user, which on a
// single-user host includes every agent (AGENTS.md §3.0). By default such a
// process may attach a debugger to this one, or read its memory through /proc,
// and a crash may leave a core file it can read later.
//
// What this does not stop: root, anyone who can already run code inside this
// process, and memory that reaches swap. Locking pages against swap is done per
// key (internal/custody, internal/broker/keyring), not here, and not at all for
// decrypted content. Chuvar is not a hardened store and this does not make it
// one.
package memhygiene

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Protection reports what HardenProcess actually put in place, so a caller can
// tell the operator the truth on a platform that supports less.
type Protection struct {
	// NonDumpable means the kernel refuses same-user debugger attachment and
	// reads of this process's memory and environment. Linux only.
	NonDumpable bool
}

// HardenProcess disables core files and, where the platform allows it, marks
// the process non-dumpable. It covers nothing that happened before it ran, so
// call it first thing in main, before reading configuration or keys.
//
// An error means a protection this platform does support could not be applied.
// Treat it as fatal: carrying on would leave the process less protected than
// its operator has been told.
func HardenProcess() (Protection, error) {
	// Hard limit too, so nothing later in this process can raise it again.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return Protection{}, fmt.Errorf("memhygiene: disabling core files: %w", err)
	}
	nonDumpable, err := setNonDumpable()
	if err != nil {
		return Protection{}, err
	}
	return Protection{NonDumpable: nonDumpable}, nil
}
