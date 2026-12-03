package hostcmd

import (
	"slices"
	"testing"
)

func TestTLSGroupList(t *testing.T) {
	got := TLSGroupList("?*X25519MLKEM768 / ?*x25519:prime256v1:secp384r1:P-521:ffdhe2048:brainpoolP256r1")
	want := []string{"X25519MLKEM768", "X25519", "CurveP256", "CurveP384", "CurveP521", "ffdhe2048", "brainpoolP256r1"}
	if !slices.Equal(got, want) {
		t.Fatalf("TLSGroupList = %q, want %q", got, want)
	}
}

func TestTLSProtocol(t *testing.T) {
	for in, want := range map[string]string{"TLSv1.3": "TLSv1.3", "tls1.2": "TLSv1.2", "TLSv1": "TLSv1", "SSLv3": "SSLv3", "foo": "foo"} {
		if got := TLSProtocol(in); got != want {
			t.Errorf("TLSProtocol(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCertKeyFromPEM(t *testing.T) {
	pemKey := "-----BEGIN PUBLIC KEY-----\n" +
		"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEi7FY2fRMyfC6MtqjoRXOTV4rbrP3\n" +
		"NXsNHjlcvKsGKNzvwx0ujd6NSAE+Z+CIbrRxZD11M/e4J4eu+Qhz8525Gw==\n" +
		"-----END PUBLIC KEY-----\n"
	key, fp, ok := CertKeyFromPEM([]byte("noise\n" + pemKey))
	if !ok || key != "ecdsa:256" || len(fp) != len("SHA256:")+43 {
		t.Fatalf("CertKeyFromPEM = %q %q %v", key, fp, ok)
	}
	if _, _, ok := CertKeyFromPEM([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")); ok {
		t.Fatal("non public key block accepted")
	}
}
