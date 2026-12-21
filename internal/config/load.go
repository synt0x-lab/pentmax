package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	// EnvPrefix is the prefix of every configuration environment variable.
	EnvPrefix = "PENTMAX_"
	// EnvConfigFile names the environment variable holding the path of the
	// YAML configuration file (alternative to the --config flag).
	EnvConfigFile = EnvPrefix + "CONFIG"
	// fileSuffix marks environment variables that name a file containing
	// the value (secrets only).
	fileSuffix = "_FILE"

	maxConfigFileBytes = 1 << 20  // 1 MiB
	maxSecretFileBytes = 64 << 10 // 64 KiB
)

var (
	secretType   = reflect.TypeFor[Secret]()
	durationType = reflect.TypeFor[time.Duration]()
)

// Source describes where configuration is read from.
type Source struct {
	// File is the path of the optional YAML configuration file; empty means
	// no file.
	File string
	// Environ is the process environment as KEY=VALUE pairs, normally
	// os.Environ(). It is passed explicitly to keep loading testable.
	Environ []string
}

// Load builds the configuration from defaults, the optional YAML file and the
// environment. It does not validate semantics; call Config.Validate.
func Load(src Source) (Config, error) {
	cfg := Default()

	if src.File != "" {
		b, err := readFileLimited(src.File, maxConfigFileBytes)
		if err != nil {
			return Config{}, fmt.Errorf("reading configuration file: %w", err)
		}
		if err := decodeYAML(b, &cfg); err != nil {
			return Config{}, fmt.Errorf("configuration file %s: %w", src.File, err)
		}
	}

	if err := applyEnv(&cfg, src.Environ); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// EnvName returns the environment variable for a configuration key path such
// as "server.listen_address". Secrets use the *_FILE variant.
func EnvName(path string, secret bool) string {
	name := EnvPrefix + strings.ToUpper(strings.ReplaceAll(path, ".", "_"))
	if secret {
		name += fileSuffix
	}
	return name
}

// leaf is a settable configuration field.
type leaf struct {
	path   string
	env    string
	secret bool
	value  reflect.Value
}

// leaves walks the configuration struct and returns all leaf fields.
func leaves(v reflect.Value, prefix string) []leaf {
	var out []leaf
	t := v.Type()
	for i := range t.NumField() {
		sf := t.Field(i)
		name, _, _ := strings.Cut(sf.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}
		path := name
		if prefix != "" {
			path = prefix + "." + name
		}
		fv := v.Field(i)
		if fv.Kind() == reflect.Struct && fv.Type() != secretType {
			out = append(out, leaves(fv, path)...)
			continue
		}
		secret := fv.Type() == secretType
		out = append(out, leaf{path: path, env: EnvName(path, secret), secret: secret, value: fv})
	}
	return out
}

// decodeYAML strictly decodes a single YAML document into cfg.
func decodeYAML(b []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)

	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // empty file or comments only
		}
		return err
	}

	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("multiple YAML documents are not supported")
	}
	return nil
}

// applyEnv overrides configuration values from PENTMAX_* variables. Unknown
// PENTMAX_* variables and secrets passed as plain values are errors.
func applyEnv(cfg *Config, environ []string) error {
	known := make(map[string]leaf)
	plainSecret := make(map[string]string) // plain name → *_FILE name
	for _, l := range leaves(reflect.ValueOf(cfg).Elem(), "") {
		known[l.env] = l
		if l.secret {
			plainSecret[strings.TrimSuffix(l.env, fileSuffix)] = l.env
		}
	}

	env := make(map[string]string)
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(strings.ToUpper(k), EnvPrefix) || k == EnvConfigFile {
			continue
		}
		env[k] = v // later duplicates win, as with os.Getenv
	}

	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)

	var errs []error
	for _, name := range names {
		l, ok := known[name]
		if !ok {
			if fileVar, isSecret := plainSecret[name]; isSecret {
				errs = append(errs, fmt.Errorf("%s: secrets cannot be passed as plain environment variables; "+
					"write the value to a file and set %s", name, fileVar))
			} else {
				errs = append(errs, fmt.Errorf("%s: unknown configuration environment variable", name))
			}
			continue
		}
		if err := setFromEnv(l, env[name]); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// setFromEnv parses raw into the leaf's value. Error messages never contain
// secret values.
func setFromEnv(l leaf, raw string) error {
	v := l.value

	switch {
	case l.secret:
		secret, err := readSecretFile(raw)
		if err != nil {
			return err
		}
		v.Set(reflect.ValueOf(secret))
		return nil
	case v.Type() == durationType:
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("invalid duration %q (examples: 30s, 5m)", raw)
		}
		v.SetInt(int64(d))
		return nil
	}

	// Only the kinds used by Config are supported; others fail in default.
	switch v.Kind() {
	case reflect.String:
		v.SetString(raw)
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, v.Type().Bits())
		if err != nil {
			return fmt.Errorf("invalid integer %q", raw)
		}
		v.SetInt(n)
	case reflect.Bool:
		b, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("invalid boolean %q", raw)
		}
		v.SetBool(b)
	default:
		return fmt.Errorf("unsupported configuration type %s", v.Type())
	}
	return nil
}

// readSecretFile reads a secret from path. A single trailing line ending is
// removed (files written by editors or `echo` usually have one).
func readSecretFile(path string) (Secret, error) {
	if strings.TrimSpace(path) == "" {
		return Secret{}, errors.New("file path is empty")
	}
	b, err := readFileLimited(path, maxSecretFileBytes)
	if err != nil {
		return Secret{}, fmt.Errorf("reading secret file: %w", err)
	}
	s := string(b)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	if s == "" {
		return Secret{}, fmt.Errorf("secret file %s is empty", path)
	}
	return Secret{value: s}, nil
}

// readFileLimited reads at most limit bytes and fails if the file is larger.
func readFileLimited(path string, limit int64) ([]byte, error) {
	// The path comes from the operator (flag or environment), not from
	// untrusted input.
	f, err := os.Open(path) //nolint:gosec // G304: operator-provided configuration path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s exceeds the maximum size of %d bytes", path, limit)
	}
	return b, nil
}
