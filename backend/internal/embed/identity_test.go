package embed

import (
	"os"
	"strings"
	"testing"
)

// If this fails, the vectors that are stored under the old identity have to be
// made again. Only change it together with that.
func TestIdentity_Strings(t *testing.T) {
	for _, tt := range []struct {
		of   Identity
		want string
	}{
		{miniLM, "all-MiniLM-L6-v2/Q8_0/mean@leliuga/all-MiniLM-L6-v2-GGUF:ddf2e25d5b8530422e7b14aa39f33a657ff9aec0#sha256:e5ec722e8c82dc4ffaf965175ca472f5da3f97b695590b5b0780bdbfa29bcaf3"},
		{Stub{}.Identity(), "stub@1#sha256:"},
	} {
		if got := tt.of.String(); got != tt.want {
			t.Errorf("identity = %s, want %s", got, tt.want)
		}
	}
}

func TestIdentity_StringIsOneToOne(t *testing.T) {
	parts := []string{"", "m", "y", "1", "@", "#", "%", "x@y", "m@x", "%40", "#sha256:", "1#sha256:", "@1#sha256:"}
	seen := map[string]Identity{}
	for _, name := range parts {
		for _, version := range parts {
			for _, sum := range parts {
				id := Identity{Name: name, Version: version, SHA256: sum}
				if other, ok := seen[id.String()]; ok {
					t.Errorf("%#v and %#v are both %s", id, other, id)
				}
				seen[id.String()] = id
			}
		}
	}
}

func TestIdentity_Comparable(t *testing.T) {
	a := Identity{Name: "a", Version: "1", SHA256: "x"}
	for _, tt := range []struct {
		name string
		b    Identity
		want bool
	}{
		{"same", Identity{Name: "a", Version: "1", SHA256: "x"}, true},
		{"other name", Identity{Name: "b", Version: "1", SHA256: "x"}, false},
		{"other version", Identity{Name: "a", Version: "2", SHA256: "x"}, false},
		{"other sum", Identity{Name: "a", Version: "1", SHA256: "y"}, false},
		{"unknown", Identity{}, false},
	} {
		if got := a.Comparable(tt.b); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
		if got := tt.b.Comparable(a); got != tt.want {
			t.Errorf("%s, the other way round: %v", tt.name, got)
		}
	}
	if (Identity{}).Comparable(Identity{}) {
		t.Error("two unknown models are taken for the same")
	}
}

// The script that fetches the model has its own copy of what is pinned. CI runs
// this only if something under backend/ changes too.
func TestIdentity_IsWhatTheScriptFetches(t *testing.T) {
	script, err := os.ReadFile("../../../bin/fetch-embedding-model")
	if err != nil {
		t.Fatal(err)
	}
	repo, revision, _ := strings.Cut(miniLM.Version, ":")
	for _, want := range []string{
		"\nMODEL_SHA256=" + miniLM.SHA256 + "\n",
		"\nMODEL_URL=https://huggingface.co/" + repo + "/resolve/" + revision + "/$MODEL_FILE\n",
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("the script doesn't have %q", strings.TrimSpace(want))
		}
	}
}
