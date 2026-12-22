package memhygiene

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// setNonDumpable clears the dumpable flag and reads it back. The read is there
// because the caller goes on to tell the operator this protection is on.
//
// The flag is per process and does not survive execve: a child process such as
// the 1Password CLI starts dumpable again.
func setNonDumpable() (bool, error) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return false, fmt.Errorf("memhygiene: PR_SET_DUMPABLE(0): %w", err)
	}
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return false, fmt.Errorf("memhygiene: PR_GET_DUMPABLE: %w", err)
	}
	if v != 0 {
		return false, errors.New("memhygiene: the process is still dumpable after PR_SET_DUMPABLE(0)")
	}
	return true, nil
}
