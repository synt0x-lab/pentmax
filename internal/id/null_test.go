package id

import (
	"bytes"
	"testing"
)

func TestNullID(t *testing.T) {
	t.Parallel()

	if n := Optional(ID{}); n.Valid {
		t.Error("Optional(zero) is valid")
	}
	if v, err := (NullID{}).Value(); v != nil || err != nil {
		t.Errorf("NULL Value() = %v, %v", v, err)
	}

	uid, err := New()
	if err != nil {
		t.Fatal(err)
	}
	n := Optional(uid)
	v, err := n.Value()
	if err != nil {
		t.Fatal(err)
	}
	raw, ok := v.([]byte)
	if !ok || len(raw) != 16 {
		t.Fatalf("Value() = %T %v, want 16 raw bytes", v, v)
	}

	var back NullID
	if err := back.Scan(bytes.Clone(raw)); err != nil {
		t.Fatal(err)
	}
	if !back.Valid || back.ID != uid {
		t.Errorf("round trip = %+v, want %v", back, uid)
	}
	if err := back.Scan(nil); err != nil || back.Valid {
		t.Errorf("Scan(nil) = %+v, %v", back, err)
	}
	if err := back.Scan([]byte{1, 2, 3}); err == nil {
		t.Error("Scan accepted 3 bytes")
	}
}
