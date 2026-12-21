package config

import "reflect"

// Key describes one configuration leaf.
type Key struct {
	// Path is the dotted YAML path, e.g. "database.app_password".
	Path string
	// Env is the environment variable that sets the key.
	Env string
	// Secret reports whether the key is a secret (file-only).
	Secret bool
}

// Keys lists every configuration key in declaration order.
func Keys() []Key {
	cfg := Default()
	fs := leaves(reflect.ValueOf(&cfg).Elem(), "")
	keys := make([]Key, 0, len(fs))
	for _, f := range fs {
		keys = append(keys, Key{Path: f.path, Env: f.env, Secret: f.secret})
	}
	return keys
}
