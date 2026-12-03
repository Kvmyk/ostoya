package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTLSTrials(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"fixture.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, group := range []tls.CurveID{tls.X25519, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		s := httptest.NewUnstartedServer(nil)
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		s.StartTLS()
		defer s.Close()
		opts := TLSOptions{ServerName: "fixture.test", RootCAs: roots, Versions: []uint16{tls.VersionTLS12, tls.VersionTLS13}, Groups: []tls.CurveID{group, tls.CurveP384}}
		result, err := ProbeTLS(t.Context(), s.Listener.Addr().String(), opts)
		if err != nil {
			t.Fatal(err)
		}
		alg := result.Algorithms()
		for _, want := range []string{"tls-proto:TLSv1.3", "tls-group:" + group.String(), "cert-key:ecdsa:256"} {
			if !slices.Contains(alg, want) {
				t.Fatalf("%v missing %s", alg, want)
			}
		}
		if slices.Contains(alg, "tls-group:CurveP384") || slices.Contains(alg, "tls-proto:TLSv1.2") {
			t.Fatal(alg)
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := key.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"PRIVATE KEY", base64.StdEncoding.EncodeToString(private), base64.StdEncoding.EncodeToString(raw)} {
			if strings.Contains(string(encoded), secret) {
				t.Fatal("private key in result")
			}
		}
		opts.ServerName = "wrong.test"
		failed, err := ProbeTLS(t.Context(), s.Listener.Addr().String(), opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, trial := range failed.Trials {
			if trial.RequestedVersion == tls.VersionTLS13 && trial.Outcome != Inconclusive {
				t.Fatal(trial)
			}
		}
		if len(failed.Algorithms()) != 0 {
			t.Fatalf("%+v", failed)
		}
	}
}
func TestPublicKeySizes(t *testing.T) {
	for _, tc := range []struct {
		key  any
		kind string
		bits int
	}{{&rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047)}, "rsa", 2048}, {make(ed25519.PublicKey, 32), "ed25519", 256}} {
		kind, bits := publicKey(tc.key)
		if kind != tc.kind || bits != tc.bits {
			t.Fatalf("%s %d", kind, bits)
		}
	}
}
func TestTLSDeadline(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	result, err := ProbeTLS(ctx, "127.0.0.1:443", TLSOptions{Versions: []uint16{tls.VersionTLS13}})
	if !errors.Is(err, context.DeadlineExceeded) || len(result.Algorithms()) != 0 {
		t.Fatalf("result=%+v error=%v", result, err)
	}
}

func TestGroupMismatch(t *testing.T) {
	r := TLSResult{Trials: []TLSTrial{{Outcome: Accepted, RequestedGroup: tls.X25519, Group: tls.CurveP256, Version: tls.VersionTLS12}}}
	for _, a := range r.Algorithms() {
		if strings.HasPrefix(a, "tls-group:") {
			t.Fatal(a)
		}
	}
}
