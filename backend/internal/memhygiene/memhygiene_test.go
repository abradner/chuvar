package memhygiene

import (
	"bytes"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

const childEnv = "CHUVAR_MEMHYGIENE_TEST_CHILD"

// The protections are process-wide and cannot be undone, so they are applied in
// a child copy of the test binary rather than in the test process itself.
func TestHardenProcess(t *testing.T) {
	if os.Getenv(childEnv) == "1" {
		hardenedChild(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHardenProcess$", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child process: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS")) {
		t.Fatalf("the child skipped or ran nothing:\n%s", out)
	}
}

func hardenedChild(t *testing.T) {
	got, err := HardenProcess()
	if err != nil {
		t.Fatalf("HardenProcess() error = %v", err)
	}
	if want := runtime.GOOS == "linux"; got.NonDumpable != want {
		t.Errorf("NonDumpable = %v on %s, want %v", got.NonDumpable, runtime.GOOS, want)
	}

	var core unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &core); err != nil {
		t.Fatalf("Getrlimit(RLIMIT_CORE) error = %v", err)
	}
	if core.Cur != 0 || core.Max != 0 {
		t.Errorf("RLIMIT_CORE = %d/%d, want 0/0", core.Cur, core.Max)
	}

	if runtime.GOOS != "linux" {
		return
	}
	// The effect, not the flag: a same-user process may no longer read this
	// one's environment. A separate process asks, because that is the adversary.
	if os.Getuid() == 0 {
		t.Log("running as root, which may read any process: only the flag was checked")
		return
	}
	path := "/proc/" + strconv.Itoa(os.Getpid()) + "/environ"
	if out, err := exec.Command("cat", path).CombinedOutput(); err == nil {
		t.Errorf("another process read %d bytes of %s, want permission denied", len(out), path)
	}
}
