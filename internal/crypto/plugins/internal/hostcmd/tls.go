package hostcmd

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strconv"
	"strings"
)

// tlsGroups maps OpenSSL, nginx and Caddy spellings (lower case) to the
// group names used in inventory.State: Go crypto/tls CurveID names where Go
// has the group, otherwise the IANA TLS Supported Groups name.
var tlsGroups = map[string]string{
	"x25519":             "X25519",
	"x448":               "X448",
	"secp256r1":          "CurveP256",
	"prime256v1":         "CurveP256",
	"p-256":              "CurveP256",
	"p256":               "CurveP256",
	"secp384r1":          "CurveP384",
	"p-384":              "CurveP384",
	"p384":               "CurveP384",
	"secp521r1":          "CurveP521",
	"p-521":              "CurveP521",
	"p521":               "CurveP521",
	"x25519mlkem768":     "X25519MLKEM768",
	"secp256r1mlkem768":  "SecP256r1MLKEM768",
	"secp384r1mlkem1024": "SecP384r1MLKEM1024",
	"mlkem512":           "MLKEM512",
	"mlkem768":           "MLKEM768",
	"mlkem1024":          "MLKEM1024",
	"ffdhe2048":          "ffdhe2048",
	"ffdhe3072":          "ffdhe3072",
	"ffdhe4096":          "ffdhe4096",
	"ffdhe6144":          "ffdhe6144",
	"ffdhe8192":          "ffdhe8192",
}

// TLSGroup normalises a configured group name. OpenSSL 3.5 prefixes ('?',
// '*') are removed. Unknown names are returned unchanged so the classifier
// treats them as unknown rather than silently dropping them.
func TLSGroup(name string) string {
	name = strings.TrimLeft(strings.TrimSpace(name), "?*")
	if g, ok := tlsGroups[strings.ToLower(name)]; ok {
		return g
	}
	return name
}

// TLSGroupList splits an OpenSSL group list ("a:b", or OpenSSL 3.5 tuples
// "a:b / c") into normalised names.
func TLSGroupList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == '/' || r == ',' || r == ' ' }) {
		if g := TLSGroup(f); g != "" {
			out = append(out, g)
		}
	}
	return out
}

// TLSProtocol normalises protocol names to "TLSv1", "TLSv1.1", "TLSv1.2",
// "TLSv1.3", "SSLv2" or "SSLv3". Unknown names are returned unchanged.
func TLSProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tlsv1", "tlsv1.0", "tls1.0", "tls1":
		return "TLSv1"
	case "tlsv1.1", "tls1.1":
		return "TLSv1.1"
	case "tlsv1.2", "tls1.2":
		return "TLSv1.2"
	case "tlsv1.3", "tls1.3":
		return "TLSv1.3"
	case "sslv2":
		return "SSLv2"
	case "sslv3":
		return "SSLv3"
	}
	return p
}

// CertKeyFromPEM parses the first PEM "PUBLIC KEY" block (as printed by
// "openssl x509 -noout -pubkey") and returns "<type>:<bits>" for the
// cert-key category and an SPKI fingerprint "SHA256:<base64>". Other PEM
// block types are ignored.
func CertKeyFromPEM(b []byte) (key, fingerprint string, ok bool) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return "", "", false
		}
		if blk.Type != "PUBLIC KEY" {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return "", "", false
		}
		sum := sha256.Sum256(blk.Bytes)
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		switch k := pub.(type) {
		case *rsa.PublicKey:
			return "rsa:" + strconv.Itoa(k.N.BitLen()), fp, true
		case *ecdsa.PublicKey:
			return "ecdsa:" + strconv.Itoa(k.Curve.Params().BitSize), fp, true
		case ed25519.PublicKey:
			return "ed25519:256", fp, true
		default:
			return "unknown", fp, true
		}
	}
}
