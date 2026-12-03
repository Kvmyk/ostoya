package nginx

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

var host = transport.Host{ID: "lab", Address: "nginx-new", User: "ostoya"}

func labFake(t *testing.T, dir string) *transporttest.Fake {
	return pt.Fake(t, "testdata/"+dir, []pt.Fixture{
		{Command: transport.Command{Path: "/usr/sbin/nginx", Args: []string{"-V"}}, File: "nginx-V.stderr"},
		{Command: transport.Command{Path: "/usr/sbin/nginx", Args: []string{"-T"}, Sudo: true}, File: "nginx-T.stdout"},
		{Command: transport.Command{Path: "/usr/bin/openssl", Args: []string{"x509", "-noout", "-pubkey", "-in", "/run/nginx.crt"}}, File: "x509-pubkey.stdout"},
	})
}

func TestInspectLab(t *testing.T) {
	for dir, version := range map[string]string{
		"nginx-old": "nginx/1.22.1; OpenSSL 3.0.22",
		"nginx-new": "nginx/1.26.3; OpenSSL 3.5.9",
	} {
		st, err := New(labFake(t, dir)).Inspect(context.Background(), host)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		if st.Service != "nginx" || st.Version != version || st.Level != 0 {
			t.Errorf("%s: service %q version %q level %d", dir, st.Service, st.Version, st.Level)
		}
		want := []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3", "cert-key:ecdsa:256"}
		if !slices.Equal(st.Algorithms, want) {
			t.Errorf("%s: Algorithms = %q, want %q", dir, st.Algorithms, want)
		}
		if len(st.PublicFingerprints) != 1 || !strings.HasPrefix(st.PublicFingerprints[0], "SHA256:") {
			t.Errorf("%s: fingerprints = %q", dir, st.PublicFingerprints)
		}
	}
}

func TestParseConfigDirectives(t *testing.T) {
	conf := `# configuration file /etc/nginx/nginx.conf:
http {
    ssl_protocols TLSv1 TLSv1.2; # legacy
    ssl_ecdh_curve "X25519MLKEM768:x25519:prime256v1";
    ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:HIGH:!aNULL:ECDHE-RSA-AES128-SHA';
    server {
        ssl_certificate /etc/ssl/a.pem;
        ssl_certificate /etc/ssl/$ssl_server_name.pem;
        ssl_certificate_key /etc/ssl/a.key;
        location / { return 200 "#;{}"; }
    }
}
stream { ssl_protocols TLSv1.3; }
`
	c := parseConfig([]byte(conf))
	if want := []string{"TLSv1", "TLSv1.2", "TLSv1.3"}; !slices.Equal(c.protocols, want) {
		t.Errorf("protocols = %q", c.protocols)
	}
	if want := []string{"X25519MLKEM768", "X25519", "CurveP256"}; !slices.Equal(c.groups, want) {
		t.Errorf("groups = %q", c.groups)
	}
	if want := []string{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA"}; !slices.Equal(c.ciphers, want) {
		t.Errorf("ciphers = %q", c.ciphers)
	}
	if want := []string{"/etc/ssl/a.pem", "/etc/ssl/$ssl_server_name.pem"}; !slices.Equal(c.certificates, want) {
		t.Errorf("certificates = %q", c.certificates)
	}

	c = parseConfig([]byte("ssl_ecdh_curve auto; ssl_conf_command Groups ?*X25519MLKEM768/x25519;"))
	if want := []string{"X25519MLKEM768", "X25519"}; !slices.Equal(c.groups, want) {
		t.Errorf("ssl_conf_command groups = %q", c.groups)
	}
}

// Invariant 2: ssl_certificate_key is never passed to any command, only
// "nginx -T" runs with sudo, and unsafe paths are skipped.
func TestCommandsNeverTouchPrivateKeys(t *testing.T) {
	f := labFake(t, "nginx-new")
	k := transport.Command{Path: "/usr/sbin/nginx", Args: []string{"-T"}, Sudo: true}.String()
	r := f.Responses[k]
	r.Stdout = append(append([]byte{}, r.Stdout...), "ssl_certificate /etc/x;touch;\nssl_certificate /etc/$host.crt;\n"...)
	f.Responses[k] = r
	if _, err := New(f).Inspect(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		s := c.String()
		if c.Sudo && s != "sudo -n -- /usr/sbin/nginx -T" {
			t.Errorf("unexpected privileged command %q", s)
		}
		if strings.Contains(s, "nginx.key") || strings.Contains(s, "touch") || strings.Contains(s, "$host") {
			t.Errorf("unsafe command %q", s)
		}
	}
}

func TestNoPrivateKeyMaterialInStateOrErrors(t *testing.T) {
	f := labFake(t, "nginx-new")
	// A certificate file that bundles its private key.
	k := transport.Command{Path: "/usr/bin/openssl", Args: []string{"x509", "-noout", "-pubkey", "-in", "/run/nginx.crt"}}.String()
	r := f.Responses[k]
	r.Stdout = append(append([]byte{}, r.Stdout...), pt.PrivateKeyPEM...)
	f.Responses[k] = r
	st, err := New(f).Inspect(context.Background(), host)
	pt.AssertNoKeyMaterial(t, st, err)

	pt.PoisonOutputs(f)
	st, err = New(f).Inspect(context.Background(), host)
	pt.AssertNoKeyMaterial(t, st, err)
}

func TestDetect(t *testing.T) {
	if ok, err := New(labFake(t, "nginx-old")).Detect(context.Background(), host); err != nil || !ok {
		t.Fatalf("Detect = %v, %v", ok, err)
	}
	if ok, err := New(&transporttest.Fake{}).Detect(context.Background(), host); err != nil || ok {
		t.Fatalf("Detect without nginx = %v, %v", ok, err)
	}
}

func FuzzDirectives(f *testing.F) {
	f.Add([]byte(`a "b\"c" 'd' \e; f { g; } # h`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_ = parseConfig(b)
		_, _ = parseVersion(b)
	})
}
