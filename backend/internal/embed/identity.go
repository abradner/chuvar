package embed

import "strings"

// Identity says which model made a vector. Vectors can only be compared if the
// same model made them: between two models the distance means nothing, and it
// looks like any other number. Store the identity with the vectors, and embed
// everything again when it changes.
//
// It says what the vectors are meant to be from. How far that was checked is for
// the Embedder to say: see LocalModel.Identity.
//
// The engine's version is not part of it: another llama.cpp build should give the
// same vectors but for rounding.
type Identity struct {
	// Name is the model with everything that changes what it gives: how far
	// its numbers were rounded, and how the word pieces are made into one vector.
	Name string
	// Version is where the model's file is from: the publisher's revision.
	Version string
	// SHA256 is the sum of the model's file, in lower-case hex. Empty if there
	// is no file, as for Stub.
	SHA256 string
}

// String is a form to store and compare. Two identities never have the same one:
// the characters that separate the fields are escaped within them. It is part of
// what is stored, so changing it means that every vector has to be made again.
func (id Identity) String() string {
	return separators.Replace(id.Name) + "@" + separators.Replace(id.Version) + "#sha256:" + separators.Replace(id.SHA256)
}

var separators = strings.NewReplacer("%", "%25", "@", "%40", "#", "%23")

// Comparable reports whether vectors of the two identities may be compared. Not
// knowing where a vector is from is never a match, not even with itself.
func (id Identity) Comparable(other Identity) bool {
	return id != Identity{} && id == other
}

// Identified is an Embedder that can say which model its vectors come from.
type Identified interface {
	Embedder
	Identity() Identity
}

// Identity tells the stub's vectors from a model's.
func (Stub) Identity() Identity {
	return Identity{Name: "stub", Version: "1"}
}
