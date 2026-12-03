package caddy

import (
	_ "embed"
	"slices"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/planning"
)

//go:embed templates/tls.caddy
var fileTemplate string

// ManagedPath is the snippet Ostoya writes. It holds subdirectives of the tls
// directive, so the host's Caddyfile must import /etc/caddy/ostoya/*.caddy
// inside the tls block of each site.
const ManagedPath = "/etc/caddy/ostoya/tls.caddy"

// curveTokens maps canonical group names to Caddy curve names.
// Source: https://github.com/caddyserver/caddy/blob/v2.10.2/modules/caddytls/values.go
var curveTokens = map[string]string{
	"X25519MLKEM768": "x25519mlkem768",
	"X25519":         "x25519",
	"CurveP256":      "secp256r1",
	"CurveP384":      "secp384r1",
	"CurveP521":      "secp521r1",
}

var managedFile = managed.File{
	Path:     ManagedPath,
	Template: fileTemplate,
	Lists: []managed.List{
		// "protocols <min>": Caddy's maximum, and its default, is TLS 1.3.
		{Separator: " ", Vocabulary: []string{"tls1.2", "tls1.3"}},
		{Separator: " ", Vocabulary: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
	},
}

// planCaddy applies the version constraints of Caddy and of the Go release
// it was built with (caddy build-info):
//
//   - Caddy supports only TLS 1.2 and 1.3
//     (https://caddyserver.com/docs/caddyfile/directives/tls);
//   - X25519MLKEM768 needs Go 1.24 (https://go.dev/doc/go1.24#cryptotlspkgcryptotls),
//     the x25519mlkem768 curve name needs Caddy 2.10
//     (https://github.com/caddyserver/caddy/releases/tag/v2.10.0), and the
//     group needs TLS 1.3.
func planCaddy(s inventory.State, p policy.Profile) ([]plan.Change, error) {
	pl, err := planning.New(Name, s, p)
	if err != nil {
		return nil, err
	}
	cv, okC := planning.ParseVersion(s.Version, "Caddy v")
	gv, okG := planning.ParseVersion(s.Version, "Go ")
	if !okC || !cv.AtLeast(2, 0, 0) {
		return nil, pl.Unreachable("the Caddy version is unknown")
	}
	protocols, groups, err := pl.TLS(planning.TLSDialect{
		Protocol: func(name string) (string, string) {
			switch name {
			case "TLSv1.2":
				return "tls1.2", ""
			case "TLSv1.3":
				return "tls1.3", ""
			}
			return "", name + " is not supported by Caddy"
		},
		Group: func(name string, tls13 bool) (string, string) {
			token, ok := curveTokens[name]
			switch {
			case !ok:
				return "", name + " cannot be configured in Caddy by Ostoya"
			case planning.Hybrid(name) && !cv.AtLeast(2, 10, 0):
				return "", name + " needs Caddy 2.10 or later"
			case planning.Hybrid(name) && !okG:
				return "", name + " needs Go 1.24, and the Go version of Caddy is unknown"
			case planning.Hybrid(name) && !gv.AtLeast(1, 24, 0):
				return "", name + " needs Caddy built with Go 1.24 or later"
			case planning.Hybrid(name) && !tls13:
				return "", name + " needs TLSv1.3"
			}
			return token, ""
		},
	})
	if err != nil {
		return nil, err
	}
	// Caddy takes a range. The profile's protocols must form one that ends
	// at TLS 1.3; the file names its lower end.
	has := func(v string) bool {
		return slices.ContainsFunc(protocols, func(c planning.Candidate) bool { return c.Algorithm == level.TLSProto+":"+v })
	}
	if !has("TLSv1.3") {
		return nil, pl.Unreachable("Caddy can express only TLS ranges that end at TLSv1.3")
	}
	lowest := "tls1.3"
	if has("TLSv1.2") {
		lowest = "tls1.2"
	}
	actions, pending := pl.TLSPending()
	projected, err := pl.Project(planning.TLSReplaced, pending, protocols, groups)
	if err != nil {
		return nil, err
	}
	return pl.FileChange(managedFile, [][]string{{lowest}, planning.Tokens(groups)}, projected, actions)
}
