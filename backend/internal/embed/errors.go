package embed

import (
	"errors"
	"fmt"
)

// What can go wrong, by what the caller can do about it. Every error from
// LocalModel.Embed is one of these (errors.Is), or context.Canceled if the
// caller gave up. None has any of the text in it, nor any words that the model's
// program sent, since that could repeat the text.
var (
	// ErrUnavailable: the model is not running, still starting, or too slow. The
	// same call may work later.
	ErrUnavailable = errors.New("embed: the local model is not available")

	// ErrUnusable: something answers, or could, but not as it must: a socket
	// that others can reach, another model, a broken vector. Trying again does
	// not help; the operator has to look at it.
	ErrUnusable = errors.New("embed: the local model must not be used")

	// ErrText: the model is fine and this text has no vector. Trying again does
	// not help, another text will work. The kinds below are all ErrText too.
	//
	// The model would give a vector for the last two, but it would be that of
	// another text: of the beginning, or of the text with other words in it.
	// What is missing could then be neither found nor told apart, and nobody
	// would know.
	ErrText = errors.New("embed: this text cannot be embedded")

	// ErrTextEmpty: there is nothing to embed.
	ErrTextEmpty = fmt.Errorf("%w: there are no words in it", ErrText)

	// ErrTextTooLong: it has more word pieces than the model reads.
	ErrTextTooLong = fmt.Errorf("%w: it is longer than the model reads", ErrText)

	// ErrTextUnreadable: there is a character in it that the model doesn't know,
	// or takes for another one. That is so for most emoji, a few signs such as ≠,
	// and every letter outside Latin script (see readable). One is enough: an
	// English text with one Korean name in it has no vector either.
	ErrTextUnreadable = fmt.Errorf("%w: there is a character in it that the model can't read", ErrText)
)
