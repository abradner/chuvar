package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

func assertNonDumpable(t *testing.T) {
	t.Helper()
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("PR_GET_DUMPABLE: %v", err)
	}
	if v != 0 {
		t.Errorf("dumpable = %d after run(), want 0", v)
	}
}
