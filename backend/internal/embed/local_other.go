//go:build !linux && !darwin

package embed

import (
	"context"
	"fmt"
)

// LocalModel is for Linux and macOS only. It has to ask the kernel whose
// program has the model's socket, and knows how to ask only those two.
type LocalModel struct{}

var _ Identified = (*LocalModel)(nil)

var errOtherSystem = fmt.Errorf("%w: it is for Linux and macOS only", ErrUnusable)

// NewLocalModel always refuses on this system.
func NewLocalModel(string) (*LocalModel, error) { return nil, errOtherSystem }

func (*LocalModel) Identity() Identity { return miniLM }

func (*LocalModel) Embed(context.Context, string) ([]float32, error) {
	return nil, errOtherSystem
}
