package lease

import (
	"fmt"
	"log/slog"
)

// Redacted is the text every redacting wrapper prints in place of a secret.
const Redacted = "[REDACTED]"

// Secret wraps a value that must not leak through logs, errors or fmt output.
// String, GoString, Format, MarshalJSON, MarshalText and LogValue all print
// Redacted; only Reveal returns the value. Callers who must hand a session
// around inside their own structs can wrap it in Secret to keep that property,
// even in an unexported field. Comparing two Secrets with == compares which
// NewSecret call made them, not the values they hold.
type Secret[T any] struct {
	// fmt cannot call Format on a Secret held in an unexported field and walks
	// its fields instead. It follows a single pointer under some verbs (%s),
	// never a pointer to a pointer.
	v **T
}

// NewSecret wraps v.
func NewSecret[T any](v T) Secret[T] {
	p := &v
	return Secret[T]{v: &p}
}

// Reveal returns the wrapped value, or the zero value for a zero Secret.
func (s Secret[T]) Reveal() T {
	if s.v == nil {
		var zero T
		return zero
	}
	return **s.v
}

// String implements fmt.Stringer.
func (Secret[T]) String() string { return Redacted }

// GoString implements fmt.GoStringer.
func (Secret[T]) GoString() string { return Redacted }

// Format implements fmt.Formatter for every verb, including %+v and %#v.
func (Secret[T]) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// MarshalJSON redacts instead of encoding the value.
func (Secret[T]) MarshalJSON() ([]byte, error) { return []byte(`"` + Redacted + `"`), nil }

// MarshalText redacts instead of encoding the value.
func (Secret[T]) MarshalText() ([]byte, error) { return []byte(Redacted), nil }

// LogValue implements slog.LogValuer.
func (Secret[T]) LogValue() slog.Value { return slog.StringValue(Redacted) }
