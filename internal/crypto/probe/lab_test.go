//go:build integration

package probe

import (
	"crypto/tls"
	"slices"
	"testing"
)

// Run on the lab network with the public lab roots in the runner trust store or SSL_CERT_FILE.
// Each TLS fixture needs a DNS SAN matching its Compose service name.
func TestLabCryptoOffers(t *testing.T) {
	for _, name := range []string{"ssh-old", "ssh-new"} {
		t.Run(name, func(t *testing.T) {
			r, err := ProbeSSH(t.Context(), name+":22")
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(r.Algorithms(), "ssh-kex:mlkem768x25519-sha256") != (name == "ssh-new") {
				t.Fatal(r.Algorithms())
			}
		})
	}
	for _, name := range []string{"nginx-old", "nginx-new", "caddy"} {
		t.Run(name, func(t *testing.T) {

			opts := TLSOptions{ServerName: name, Versions: []uint16{tls.VersionTLS13}, Groups: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
			r, err := ProbeTLS(t.Context(), name+":443", opts)
			if err != nil {
				t.Fatal(err)
			}
			a := r.Algorithms()
			if !slices.Contains(a, "tls-group:X25519") || slices.Contains(a, "tls-group:X25519MLKEM768") != (name != "nginx-old") {
				t.Fatalf("%+v", r.Trials)
			}
			if name == "nginx-old" && r.Trials[2].Reason != "peer rejected offered handshake" {
				t.Fatalf("expected peer handshake alert for hybrid offer: %+v", r.Trials[2])
			}
		})
	}
}
