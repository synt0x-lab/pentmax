package config

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// smtpHostPattern admits a host name or an IP address; the certificate of a
// TLS connection is verified for it.
var smtpHostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9a-fA-F:.]{2,45}$`)

// maxMailPasswordBytes bounds mail.password. The password is the provider's,
// not one pentmax generates, so the generated-secret rules (length, variety,
// placeholder words) do not apply.
const maxMailPasswordBytes = 512

// validate checks the mail settings. Without mail.smtp_host mail
// is off and the other keys are not checked, so that the Compose stack can
// always set mail.connect_address.
func (m *Mail) validate(p Purpose) error {
	if m.SMTPHost == "" {
		if p == PurposeSMTPForward {
			return keyError("mail.smtp_host", false, "is required")
		}
		return nil
	}
	errs := []error{intInRange("mail.smtp_port", int64(m.SMTPPort), 1, 65535)}
	if !smtpHostPattern.MatchString(m.SMTPHost) {
		errs = append(errs, keyError("mail.smtp_host", false, "must be a host name such as smtp.example.com"))
	}
	if p == PurposeSMTPForward {
		return errors.Join(errs...)
	}
	switch m.TLS {
	case MailTLSStartTLS, MailTLSImplicit:
	case MailTLSNone:
		if m.Username != "" || m.Password.IsSet() {
			errs = append(errs, keyError("mail.tls", false, "is none: the password would cross the network in clear text"))
		}
		if m.CAFile != "" {
			errs = append(errs, keyError("mail.ca_file", false, "has no effect with mail.tls none"))
		}
	default:
		errs = append(errs, keyError("mail.tls", false, "must be %s, %s or %s", MailTLSStartTLS, MailTLSImplicit, MailTLSNone))
	}
	if m.ConnectAddress != "" {
		if _, err := ParseMailAddress(m.ConnectAddress); err != nil {
			errs = append(errs, keyError("mail.connect_address", false, "%v", err))
		}
	}
	if (m.Username == "") != !m.Password.IsSet() {
		errs = append(errs, keyError("mail.username", false, "and mail.password must be set together"))
	}
	if strings.IndexFunc(m.Username, unicode.IsControl) >= 0 || len(m.Username) > 256 {
		errs = append(errs, keyError("mail.username", false, "must be at most 256 characters without control characters"))
	}
	if pw := m.Password.Reveal(); len(pw) > maxMailPasswordBytes || strings.IndexFunc(pw, unicode.IsControl) >= 0 {
		errs = append(errs, keyError("mail.password", true, "must be at most %d bytes without control characters", maxMailPasswordBytes))
	}
	if _, err := ParseMailFrom(m.From); err != nil {
		errs = append(errs, keyError("mail.from", false, "%v", err))
	}
	if strings.IndexFunc(m.CAFile, unicode.IsControl) >= 0 {
		errs = append(errs, keyError("mail.ca_file", false, "must not contain control characters"))
	}
	errs = append(errs, durationBetween("mail.timeout", m.Timeout, 5*time.Second, 5*time.Minute))
	return errors.Join(errs...)
}

// ParseMailFrom parses mail.from: one address, optionally with a display
// name, without line breaks (no header injection).
func ParseMailFrom(s string) (*mail.Address, error) {
	if s == "" {
		return nil, errors.New("is required, e.g. Pentmax <pentmax@example.com>")
	}
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("must be on one line")
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return nil, fmt.Errorf("must be an address such as Pentmax <pentmax@example.com>: %w", err)
	}
	return a, nil
}

// ParseMailAddress checks a host:port with a port in range.
func ParseMailAddress(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return "", errors.New("must be host:port, e.g. smtp-forward:2525")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", errors.New("has an invalid port")
	}
	return net.JoinHostPort(host, port), nil
}
