package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
)

const limit = 16 << 10

//go:embed 50-ostoya.conf
var sshTemplate string

//go:embed tls.conf
var nginxTemplate string

//go:embed tls.caddy
var caddyTemplate string

type rule struct{ separator, vocabulary string }
type service struct {
	path, template string
	lists          []rule
}

var services = map[string]service{
	"sshd":  {"/etc/ssh/sshd_config.d/50-ostoya.conf", sshTemplate, []rule{{",", "mlkem1024nistp384-sha384 mlkem768x25519-sha256 mlkem768nistp256-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521"}}},
	"nginx": {"/etc/nginx/ostoya/tls.conf", nginxTemplate, []rule{{" ", "TLSv1.2 TLSv1.3"}, {":", "X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 X25519 X448 prime256v1 secp384r1 secp521r1"}}},
	"caddy": {"/etc/caddy/ostoya/tls.caddy", caddyTemplate, []rule{{" ", "tls1.2 tls1.3"}, {" ", "x25519mlkem768 x25519 secp256r1 secp384r1 secp521r1"}}},
}

func (s service) valid(data []byte) bool {
	if len(data) > limit {
		return false
	}
	lines := strings.Split(string(data), "\n")
	pattern := strings.Split(s.template, "\n")
	if len(lines) != len(pattern) {
		return false
	}
	n := 0
	for i, line := range pattern {
		prefix, suffix, ok := strings.Cut(line, "%s")
		if !ok {
			if line != lines[i] {
				return false
			}
			continue
		}
		middle, ok := strings.CutPrefix(lines[i], prefix)
		if !ok {
			return false
		}
		middle, ok = strings.CutSuffix(middle, suffix)
		if !ok {
			return false
		}
		r := s.lists[n]
		n++
		values := strings.Split(middle, r.separator)
		allowed := strings.Fields(r.vocabulary)
		for j, v := range values {
			if !slices.Contains(allowed, v) || slices.Contains(values[:j], v) {
				return false
			}
		}
	}
	return true
}

var idPattern = regexp.MustCompile("^[0-9a-f]{32}$")
var hashPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
