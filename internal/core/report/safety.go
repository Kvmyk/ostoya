package report

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
)

// ErrKeyMaterial reports input that looks like private key material. The error
// never repeats the input.
var ErrKeyMaterial = errors.New("input looks like private key material")

const (
	maxMessage = 500
	withheld   = "[withheld: possible private key material]"
)

var (
	keyMarkers = []string{"private key", "-----begin", "openssh-key-v1", "age-secret-key-"}
	// A raw 32 byte key in base64, the format of WireGuard keys.
	rawKey = regexp.MustCompile(`(^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=($|[^=])`)
	blob   = regexp.MustCompile(`[A-Za-z0-9+/]{64,}`)

	hostPattern        = regexp.MustCompile(`^[A-Za-z0-9._:@%\[\]-]{1,255}$`)
	servicePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}$`)
	algorithmPattern   = regexp.MustCompile(`^[!-+\--~]{1,160}$`)
	fingerprintPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

// hasKeyMaterial errs on the side of caution. Public data that ostoya reports
// (algorithm names, versions, SHA256 fingerprints) does not match.
func hasKeyMaterial(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range keyMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	// base64 of "openssh-key-v1", the start of an OpenSSH key body.
	if strings.Contains(s, "b3BlbnNzaC1rZXktdjE") || rawKey.MatchString(s) {
		return true
	}
	for _, run := range blob.FindAllString(s, -1) {
		if strings.IndexFunc(run, unicode.IsUpper) >= 0 && strings.IndexFunc(run, unicode.IsLower) >= 0 &&
			strings.IndexFunc(run, unicode.IsDigit) >= 0 {
			return true
		}
	}
	return false
}

// SanitizeMessage makes an error message from a remote system safe to print and
// to store: one line, bounded length, and withheld entirely if it could carry
// key material.
func SanitizeMessage(s string) string {
	if hasKeyMaterial(s) {
		return withheld
	}
	clean := strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(clean) > maxMessage {
		clean = strings.ToValidUTF8(clean[:maxMessage], "") + " [truncated]"
	}
	// Removing control characters must not assemble a marker.
	if hasKeyMaterial(clean) {
		return withheld
	}
	return clean
}

func printable(s string, limit int) bool {
	return len(s) <= limit && strings.ToValidUTF8(s, "") == s &&
		strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
