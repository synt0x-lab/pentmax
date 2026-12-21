package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	netmail "net/mail"
	"strings"
	"time"
	"unicode"
)

// maxAddressLength is the longest recipient address (RFC 5321 path limit).
const maxAddressLength = 254

// ErrInvalidAddress means a recipient is not one plain address.
var ErrInvalidAddress = errors.New("mail: invalid recipient address")

// Message is one plain-text e-mail to one recipient. pentmax never sends
// HTML, attachments or several recipients in one message.
type Message struct {
	To      string
	Subject string
	Body    string
}

// checkRecipient accepts one bare address (no display name, no group), on
// one line: the address comes from the database, but a header is built
// from it.
func checkRecipient(to string) error {
	if to == "" || len(to) > maxAddressLength || strings.IndexFunc(to, unicode.IsControl) >= 0 {
		return ErrInvalidAddress
	}
	a, err := netmail.ParseAddress(to)
	if err != nil || a.Name != "" || a.Address != to {
		return ErrInvalidAddress
	}
	return nil
}

// build renders m as an RFC 5322 message with CRLF line ends. The subject
// is RFC 2047-encoded when it is not plain ASCII, the body is
// quoted-printable, so no input can start a new header line.
func build(from *netmail.Address, m Message, now time.Time) ([]byte, error) {
	if err := checkRecipient(m.To); err != nil {
		return nil, err
	}
	if strings.IndexFunc(m.Subject, unicode.IsControl) >= 0 || m.Subject == "" {
		return nil, errors.New("mail: the subject must be one non-empty line")
	}
	msgID, err := messageID(from.Address)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	header := func(name, value string) { b.WriteString(name + ": " + value + "\r\n") }
	header("From", from.String())
	header("To", "<"+m.To+">")
	header("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	header("Date", now.UTC().Format(time.RFC1123Z))
	header("Message-ID", msgID)
	header("MIME-Version", "1.0")
	header("Content-Type", `text/plain; charset="utf-8"`)
	header("Content-Transfer-Encoding", "quoted-printable")
	// Automatic mail (RFC 3834): no auto-replies, no vacation notices.
	header("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	body := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n", "\r\n")
	if _, err := qp.Write([]byte(body)); err != nil {
		return nil, fmt.Errorf("mail: encoding body: %w", err)
	}
	if err := qp.Close(); err != nil {
		return nil, fmt.Errorf("mail: encoding body: %w", err)
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}

// messageID returns a random Message-ID in the sender's domain.
func messageID(from string) (string, error) {
	_, domain, ok := strings.Cut(from, "@")
	if !ok || domain == "" {
		return "", errors.New("mail: the sender has no domain")
	}
	r := make([]byte, 16)
	if _, err := rand.Read(r); err != nil {
		return "", err
	}
	return "<" + hex.EncodeToString(r) + "@" + domain + ">", nil
}
