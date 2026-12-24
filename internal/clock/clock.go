// Package clock provides an injectable time source.
//
// Every component that makes a time-based decision (the controller deciding
// whether a grant is expired, the agent deciding whether to keep enforcing a
// grant) receives a Clock instead of calling time.Now directly. Production code
// uses Real; tests and the demo use Fake, which only moves when told to.
//
// See docs/CLOCKS.md for the clock assumptions the design relies on.
package clock

import (
	"sync"
	"time"
)

// Clock is the minimal time source used throughout the system.
//
// Now returns the component's wall-clock time. Elapsed time between two values
// returned by the same Clock must be computed with Time.Sub: for Real this uses
// Go's monotonic clock reading, so it is immune to wall-clock steps (NTP
// corrections, manual changes). Fake values carry no monotonic reading, but a
// Fake never steps unless SetWall is called, which models exactly such a step.
type Clock interface {
	Now() time.Time
}

// Real is the system clock.
type Real struct{}

// Now returns time.Now(), which carries a monotonic reading.
func (Real) Now() time.Time { return time.Now() }

// Fake is a manually advanced clock. It models two things separately:
//
//   - elapsed time (advanced with Advance), which is what a monotonic clock
//     measures, and
//   - a wall-clock offset (changed with SetOffset), which models a host whose
//     wall clock is wrong relative to true time.
//
// Now returns base + elapsed + offset. MonotonicSince returns elapsed time only
// and is unaffected by offset changes.
type Fake struct {
	mu      sync.Mutex
	base    time.Time
	elapsed time.Duration
	offset  time.Duration
}

// NewFake returns a Fake whose true time starts at start.
func NewFake(start time.Time) *Fake { return &Fake{base: start.UTC()} }

// Now returns the fake wall-clock time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.base.Add(f.elapsed + f.offset)
}

// Advance moves true time forward by d (both wall and monotonic time).
func (f *Fake) Advance(d time.Duration) {
	if d < 0 {
		panic("clock: Fake.Advance with negative duration")
	}
	f.mu.Lock()
	f.elapsed += d
	f.mu.Unlock()
}

// SetOffset sets how far this clock's wall time is from true time. A negative
// offset means the host's clock is behind (slow); positive means ahead.
// Changing the offset models a wall-clock step and does not affect Monotonic.
func (f *Fake) SetOffset(d time.Duration) {
	f.mu.Lock()
	f.offset = d
	f.mu.Unlock()
}

// Offset reports the configured wall-clock offset.
func (f *Fake) Offset() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.offset
}

// Monotonic returns the elapsed time since the Fake was created. It is
// unaffected by SetOffset, like a real monotonic clock.
func (f *Fake) Monotonic() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.elapsed
}

// Monotonic is implemented by clocks that can report a monotonic reading that
// does not jump when the wall clock is stepped.
type Monotonic interface {
	Monotonic() time.Duration
}

// RealMonotonic wraps Real with a monotonic reading measured from process start.
type RealMonotonic struct{ start time.Time }

// NewRealMonotonic returns a Real clock that also reports monotonic time.
func NewRealMonotonic() *RealMonotonic { return &RealMonotonic{start: time.Now()} }

// Now returns time.Now().
func (r *RealMonotonic) Now() time.Time { return time.Now() }

// Monotonic returns time since construction using Go's monotonic clock.
func (r *RealMonotonic) Monotonic() time.Duration { return time.Since(r.start) }

// Group advances several Fake clocks together, modelling the passage of true
// time across hosts whose wall clocks may disagree.
type Group []*Fake

// Advance moves every clock in the group forward by d.
func (g Group) Advance(d time.Duration) {
	for _, f := range g {
		f.Advance(d)
	}
}
