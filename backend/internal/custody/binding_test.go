package custody

import (
	"bytes"
	"errors"
	"testing"
)

func bindingTestKey(t *testing.T) *Key {
	t.Helper()
	raw, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	key, err := NewKey(raw)
	if err != nil {
		t.Fatalf("NewKey() error = %v", err)
	}
	return key
}

var factContent = Binding{Table: "facts", Column: "content", RowID: "0199-a"}

func TestSealAAD_OpensOnlyInItsOwnPlace(t *testing.T) {
	key := bindingTestKey(t)
	want := []byte("allergic to penicillin")
	blob, err := key.SealAAD(want, factContent)
	if err != nil {
		t.Fatalf("SealAAD() error = %v", err)
	}

	got, err := key.OpenAAD(blob, factContent)
	if err != nil {
		t.Fatalf("OpenAAD() with the sealing binding: error = %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("OpenAAD() = %q, want %q", got, want)
	}

	elsewhere := map[string]Binding{
		"another row":    {Table: "facts", Column: "content", RowID: "0199-b"},
		"another column": {Table: "facts", Column: "summary", RowID: "0199-a"},
		"another table":  {Table: "staged_diffs", Column: "content", RowID: "0199-a"},
	}
	for name, b := range elsewhere {
		t.Run(name, func(t *testing.T) {
			if got, err := key.OpenAAD(blob, b); err == nil {
				t.Fatalf("OpenAAD() in another place = %q, want an error", got)
			}
		})
	}
}

// The same characters split differently across the fields are different places.
// This fails if the fields are joined without their lengths.
func TestSealAAD_FieldBoundariesAreSignificant(t *testing.T) {
	key := bindingTestKey(t)
	pairs := []struct{ a, b Binding }{
		{Binding{"facts", "content", "x"}, Binding{"factsc", "ontent", "x"}},
		{Binding{"facts", "content", "x"}, Binding{"facts", "conten", "tx"}},
		{Binding{"a||b", "c", "d"}, Binding{"a", "b||c", "d"}},
		{Binding{"a\x00b", "c", "d"}, Binding{"a", "b\x00c", "d"}},
	}
	for _, p := range pairs {
		blob, err := key.SealAAD([]byte("secret"), p.a)
		if err != nil {
			t.Fatalf("SealAAD(%+v) error = %v", p.a, err)
		}
		if _, err := key.OpenAAD(blob, p.b); err == nil {
			t.Errorf("a value sealed for %+v opened as %+v", p.a, p.b)
		}
	}
}

func TestSealAAD_RefusesAnIncompleteBinding(t *testing.T) {
	key := bindingTestKey(t)
	raw, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	blob, err := key.SealAAD([]byte("secret"), factContent)
	if err != nil {
		t.Fatalf("SealAAD() error = %v", err)
	}

	incomplete := map[string]Binding{
		"no table":  {Column: "content", RowID: "0199-a"},
		"no column": {Table: "facts", RowID: "0199-a"},
		"no row id": {Table: "facts", Column: "content"},
		"empty":     {},
	}
	for name, b := range incomplete {
		t.Run(name, func(t *testing.T) {
			if _, err := key.SealAAD([]byte("secret"), b); !errors.Is(err, ErrIncompleteBinding) {
				t.Errorf("SealAAD() error = %v, want ErrIncompleteBinding", err)
			}
			if _, err := key.OpenAAD(blob, b); !errors.Is(err, ErrIncompleteBinding) {
				t.Errorf("OpenAAD() error = %v, want ErrIncompleteBinding", err)
			}
			if _, err := key.WrapAAD(raw, b); !errors.Is(err, ErrIncompleteBinding) {
				t.Errorf("WrapAAD() error = %v, want ErrIncompleteBinding", err)
			}
			if _, err := key.UnwrapAAD(blob, b); !errors.Is(err, ErrIncompleteBinding) {
				t.Errorf("UnwrapAAD() error = %v, want ErrIncompleteBinding", err)
			}
		})
	}
}

// A bound value must not open through the unbound call, nor the reverse:
// otherwise a caller that forgets the binding silently loses the protection.
func TestSealAAD_BoundAndUnboundDoNotMix(t *testing.T) {
	key := bindingTestKey(t)
	bound, err := key.SealAAD([]byte("secret"), factContent)
	if err != nil {
		t.Fatalf("SealAAD() error = %v", err)
	}
	if _, err := key.Open(bound); err == nil {
		t.Error("Open() accepted a value sealed with a binding")
	}
	unbound, err := key.Seal([]byte("secret"))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	if _, err := key.OpenAAD(unbound, factContent); err == nil {
		t.Error("OpenAAD() accepted a value sealed without a binding")
	}
}

func TestOpenAAD_RejectsWrongKeyAndAlteredBlob(t *testing.T) {
	key := bindingTestKey(t)
	blob, err := key.SealAAD([]byte("secret"), factContent)
	if err != nil {
		t.Fatalf("SealAAD() error = %v", err)
	}
	if _, err := bindingTestKey(t).OpenAAD(blob, factContent); err == nil {
		t.Error("OpenAAD() succeeded under a different key")
	}
	for i := range blob {
		altered := bytes.Clone(blob)
		altered[i] ^= 1
		if _, err := key.OpenAAD(altered, factContent); err == nil {
			t.Fatalf("OpenAAD() accepted a blob with byte %d altered", i)
		}
	}
	if _, err := key.OpenAAD(nil, factContent); err == nil {
		t.Error("OpenAAD() accepted an empty blob")
	}
}

func TestWrapAAD_UnwrapsOnlyInItsOwnPlace(t *testing.T) {
	kek := bindingTestKey(t)
	raw, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	dek, err := NewKey(bytes.Clone(raw)) // NewKey clears what it is given
	if err != nil {
		t.Fatalf("NewKey() error = %v", err)
	}
	sealed, err := dek.Seal([]byte("payload"))
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}

	here := Binding{Table: "data_keys", Column: "wrapped_key", RowID: "vault"}
	wrapped, err := kek.WrapAAD(raw, here)
	if err != nil {
		t.Fatalf("WrapAAD() error = %v", err)
	}
	got, err := kek.UnwrapAAD(wrapped, here)
	if err != nil {
		t.Fatalf("UnwrapAAD() error = %v", err)
	}
	if opened, err := got.Open(sealed); err != nil || !bytes.Equal(opened, []byte("payload")) {
		t.Errorf("the unwrapped key opened %q, error = %v; want the original key back", opened, err)
	}

	there := Binding{Table: "data_keys", Column: "wrapped_key", RowID: "secrets"}
	if _, err := kek.UnwrapAAD(wrapped, there); err == nil {
		t.Error("UnwrapAAD() accepted a key wrapped for another row")
	}
	if _, err := kek.WrapAAD(raw[:KeyLen-1], here); !errors.Is(err, ErrKeyLen) {
		t.Errorf("WrapAAD() of a short key: error = %v, want ErrKeyLen", err)
	}
}

// The encoding is part of the stored format: changing it makes everything
// already sealed unopenable. If this fails, the change needs a new
// bindingVersion and a plan for existing rows, not a new expected value.
func TestBinding_EncodingIsPinned(t *testing.T) {
	got, err := Binding{Table: "facts", Column: "content", RowID: "id1"}.aad()
	if err != nil {
		t.Fatalf("aad() error = %v", err)
	}
	want := []byte("chuvar/binding/v1" +
		"\x00\x00\x00\x00\x00\x00\x00\x05facts" +
		"\x00\x00\x00\x00\x00\x00\x00\x07content" +
		"\x00\x00\x00\x00\x00\x00\x00\x03id1")
	if !bytes.Equal(got, want) {
		t.Errorf("aad() = %q\nwant    %q", got, want)
	}
}
