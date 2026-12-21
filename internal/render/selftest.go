package render

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"
)

// selfTestTemplate reads everything from data.json, like report templates
// will: the strings below are Typst and HTML syntax and must appear as text.
const selfTestTemplate = `#let data = json("data.json")
#set document(title: data.title)
#set page(paper: "a4")
= #data.title
#data.body
`

// selfTestCreated fixes the self-test document's creation time, so that its
// hash is the same on every renderer with the same Typst version.
var selfTestCreated = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// SelfTestBundle returns a one-page document used by health checks.
func SelfTestBundle() Bundle {
	data, _ := json.Marshal(map[string]string{
		"title": "Pentmax renderer self-test",
		"body":  `Content is data: #import "@preview/x:0.1.0" <script>alert(1)</script> #read("/etc/passwd")`,
	})
	return Bundle{Files: map[string][]byte{Entry: []byte(selfTestTemplate), "data.json": data}}
}

// SelfTest is the outcome of SelfTestRun.
type SelfTest struct {
	Version  Version
	Duration time.Duration
	Bytes    int64
	SHA256   string
}

// SelfTestRun checks the renderer end to end: version (and token), then a
// render of SelfTestBundle.
func (c *Client) SelfTestRun(ctx context.Context) (SelfTest, error) {
	v, err := c.Version(ctx)
	if err != nil {
		return SelfTest{}, err
	}
	start := time.Now()
	r, err := c.Render(ctx, SelfTestBundle(), Params{CreatedAt: selfTestCreated, RequestID: "selftest"}, io.Discard)
	if err != nil {
		return SelfTest{Version: v}, err
	}
	return SelfTest{Version: v, Duration: time.Since(start), Bytes: r.Bytes, SHA256: hex.EncodeToString(r.SHA256[:])}, nil
}
