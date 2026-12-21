package render

import "context"

// Slot lets one render at a time hold its bundle and output in memory.
// The application has one, shared by report renders and
// template previews, so the memory budget checked at start-up
// counts one render.
type Slot chan struct{}

// NewSlot returns a free slot.
func NewSlot() Slot { return make(Slot, 1) }

// Acquire waits for the slot until ctx ends. The returned function frees it.
func (s Slot) Acquire(ctx context.Context) (func(), error) {
	select {
	case s <- struct{}{}:
		return func() { <-s }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
