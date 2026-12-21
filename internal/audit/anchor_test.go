package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/pentmax/internal/id"
)

const hash64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseAnchor(t *testing.T) {
	t.Parallel()
	a, err := ParseAnchor(" 42:" + strings.ToUpper(hash64) + " ")
	if err != nil || a.Seq != 42 || a.String() != "42:"+hash64 {
		t.Fatalf("ParseAnchor = %+v, %v", a, err)
	}
	for _, bad := range []string{"", "42", "0:" + hash64, "-1:" + hash64, "x:" + hash64, "42:abc", "42:" + hash64 + "00", "42:" + strings.Repeat("g", 64)} {
		if _, err := ParseAnchor(bad); err == nil {
			t.Errorf("ParseAnchor(%q) accepted", bad)
		}
	}
}

func TestAnchorFileRoundTrip(t *testing.T) {
	t.Parallel()
	inst, err := id.New()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := ParseAnchor("7:" + hash64)
	a.InstanceID = inst
	a.RecordedAt = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	b, err := marshalAnchor(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAnchorFile(b)
	if err != nil || got.Seq != 7 || !bytes.Equal(got.Hash, a.Hash) || got.InstanceID != inst || !got.RecordedAt.Equal(a.RecordedAt) {
		t.Fatalf("round trip = %+v, %v\n%s", got, err, b)
	}
	for name, bad := range map[string]string{
		"not JSON":       "7:" + hash64,
		"other format":   `{"format":"x","instance_id":"` + inst.String() + `","seq":7,"hash":"` + hash64 + `","recorded_at":"2026-11-28T09:00:00Z"}`,
		"unknown field":  `{"format":"pentmax-audit-anchor/1","instance_id":"` + inst.String() + `","seq":7,"hash":"` + hash64 + `","recorded_at":"2026-11-28T09:00:00Z","x":1}`,
		"position 0":     `{"format":"pentmax-audit-anchor/1","instance_id":"` + inst.String() + `","seq":0,"hash":"` + hash64 + `","recorded_at":"2026-11-28T09:00:00Z"}`,
		"no instance":    `{"format":"pentmax-audit-anchor/1","instance_id":"","seq":7,"hash":"` + hash64 + `","recorded_at":"2026-11-28T09:00:00Z"}`,
		"too large file": strings.Repeat(" ", maxAnchorFile+1),
	} {
		if _, err := ParseAnchorFile([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// marshalAnchor encodes a as an anchor file, like the anchor download.
func marshalAnchor(a Anchor) ([]byte, error) {
	return json.MarshalIndent(anchorFile{
		Format: AnchorFormat, InstanceID: a.InstanceID.String(), Seq: a.Seq,
		Hash: hex.EncodeToString(a.Hash), RecordedAt: a.RecordedAt.UTC(),
	}, "", "  ")
}
