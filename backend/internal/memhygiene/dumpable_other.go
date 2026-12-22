//go:build !linux

package memhygiene

// setNonDumpable has no equivalent wired up outside Linux, and says so instead
// of pretending. The supported deployment is Linux; other platforms are for
// development.
func setNonDumpable() (bool, error) { return false, nil }
