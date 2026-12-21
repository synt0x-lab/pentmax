package config

import (
	"errors"
	"fmt"
	"log/slog"

	"go.yaml.in/yaml/v3"
)

// redacted replaces secret values in every textual representation.
const redacted = "[REDACTED]"

// errSecretInFile is returned when a secret appears in the YAML file.
var errSecretInFile = errors.New("secrets must not be stored in the configuration file; " +
	"provide them via the corresponding *_FILE environment variable")

// Secret holds a sensitive configuration value. It is a struct (not a string
// type) so that it cannot be converted to a string by accident; the value is
// only accessible through Reveal. Every formatting, logging and encoding path
// prints "[REDACTED]".
type Secret struct {
	value string
}

// NewSecret wraps a value. Intended for tests and for code that obtains a
// secret from another trusted source.
func NewSecret(value string) Secret {
	return Secret{value: value}
}

// Reveal returns the secret value. Call it only at the point of use (e.g.
// when building a database connection) and never pass the result to a
// logger.
func (s Secret) Reveal() string {
	return s.value
}

// IsSet reports whether a non-empty value is present.
func (s Secret) IsSet() bool {
	return s.value != ""
}

// String implements fmt.Stringer.
func (Secret) String() string {
	return redacted
}

// GoString implements fmt.GoStringer.
func (Secret) GoString() string {
	return redacted
}

// Format implements fmt.Formatter so that no verb (including %d, %x, %+v)
// can print the underlying value.
func (Secret) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(redacted))
}

// LogValue implements slog.LogValuer.
func (Secret) LogValue() slog.Value {
	return slog.StringValue(redacted)
}

// MarshalText implements encoding.TextMarshaler (covers JSON, YAML and other
// text encoders).
func (Secret) MarshalText() ([]byte, error) {
	return []byte(redacted), nil
}

// MarshalJSON implements json.Marshaler.
func (Secret) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redacted + `"`), nil
}

// ReadSecretFile reads a secret from a file the way *_FILE variables are
// read (size limit, one trailing line break removed, empty refused). For
// companion binaries such as the renderer that share the conventions.
func ReadSecretFile(path string) (Secret, error) {
	return readSecretFile(path)
}

// CheckSecret applies the rules of configured secrets to a required value:
// minimum length, variety, no placeholder or control characters. Messages
// never contain the value.
func CheckSecret(name string, s Secret) error {
	return validateSecret(name, s, true)
}

// UnmarshalYAML rejects secrets in the configuration file.
func (*Secret) UnmarshalYAML(*yaml.Node) error {
	return errSecretInFile
}
