package nginx

import (
	_ "embed"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/planning"
)

//go:embed templates/tls.conf
var fileTemplate string

// ManagedPath is the file Ostoya writes. The host's nginx configuration must
// include /etc/nginx/ostoya/*.conf in each TLS server block and must not set
// ssl_protocols or ssl_ecdh_curve in that block itself (nginx rejects a
// directive given twice in one context).
const ManagedPath = "/etc/nginx/ostoya/tls.conf"

// groupTokens maps canonical group names to OpenSSL group names accepted by
// ssl_ecdh_curve.
// Source: https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/
var groupTokens = map[string]string{
	"X25519MLKEM768":     "X25519MLKEM768",
	"SecP256r1MLKEM768":  "SecP256r1MLKEM768",
	"SecP384r1MLKEM1024": "SecP384r1MLKEM1024",
	"X25519":             "X25519",
	"X448":               "X448",
	"CurveP256":          "prime256v1",
	"CurveP384":          "secp384r1",
	"CurveP521":          "secp521r1",
}

var managedFile = managed.File{
	Path:     ManagedPath,
	Template: fileTemplate,
	Lists: []managed.List{
		{Separator: " ", Vocabulary: []string{"TLSv1.2", "TLSv1.3"}},
		{Separator: ":", Vocabulary: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "X448", "prime256v1", "secp384r1", "secp521r1"}},
	},
}

// planNginx applies the version constraints of nginx and of the OpenSSL
// library nginx runs with (the "running with" version of nginx -V):
//
//   - a colon-separated ssl_ecdh_curve list needs nginx 1.11.0 and TLSv1.3 in
//     ssl_protocols needs nginx 1.13.0
//     (https://nginx.org/en/docs/http/ngx_http_ssl_module.html);
//   - TLS 1.3, X25519 and X448 need OpenSSL 1.1.1
//     (https://openssl-library.org/news/openssl-1.1.1-notes/);
//   - the hybrid ML-KEM groups need OpenSSL 3.5 and TLS 1.3
//     (https://openssl-library.org/news/openssl-3.5-notes/).
//
// Other TLS libraries (BoringSSL, LibreSSL) are not supported.
func planNginx(s inventory.State, p policy.Profile) ([]plan.Change, error) {
	pl, err := planning.New(Name, s, p)
	if err != nil {
		return nil, err
	}
	ngx, okN := planning.ParseVersion(s.Version, "nginx/")
	openssl, okO := planning.ParseVersion(s.Version, "OpenSSL ")
	switch {
	case !okN:
		return nil, pl.Unreachable("the nginx version is unknown")
	case !okO:
		return nil, pl.Unreachable("nginx does not run with a known OpenSSL version")
	case !ngx.AtLeast(1, 11, 0) || !openssl.AtLeast(1, 1, 1):
		return nil, pl.Unreachable("Ostoya needs nginx 1.11.0 and OpenSSL 1.1.1 or later")
	}
	protocols, groups, err := pl.TLS(planning.TLSDialect{
		Protocol: func(name string) (string, string) {
			switch name {
			case "TLSv1.2":
				return name, ""
			case "TLSv1.3":
				if ngx.AtLeast(1, 13, 0) {
					return name, ""
				}
				return "", "TLSv1.3 needs nginx 1.13.0 or later"
			}
			return "", name + " cannot be configured by Ostoya"
		},
		Group: func(name string, tls13 bool) (string, string) {
			token, ok := groupTokens[name]
			switch {
			case !ok:
				return "", name + " cannot be configured in nginx by Ostoya"
			case planning.Hybrid(name) && !openssl.AtLeast(3, 5, 0):
				return "", name + " needs OpenSSL 3.5 or later"
			case planning.Hybrid(name) && !tls13:
				return "", name + " needs TLSv1.3"
			}
			return token, ""
		},
	})
	if err != nil {
		return nil, err
	}
	actions, pending := pl.TLSPending()
	projected, err := pl.Project(planning.TLSReplaced, pending, protocols, groups)
	if err != nil {
		return nil, err
	}
	return pl.FileChange(managedFile, [][]string{planning.Tokens(protocols), planning.Tokens(groups)}, projected, actions)
}
