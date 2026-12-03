package signing

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// secretForms returns every common encoding of the key's private seeds. None
// of them may ever show up in output, errors or files other than the key file.
func secretForms(t *testing.T, k *PrivateKey) []string {
	t.Helper()
	var forms []string
	for _, seed := range [][]byte{k.s.ed.Seed(), k.s.ml.Bytes(), []byte(*k.s.ed)} {
		forms = append(forms,
			string(seed),
			hex.EncodeToString(seed),
			strings.ToUpper(hex.EncodeToString(seed)),
			base64.StdEncoding.EncodeToString(seed),
			base64.RawStdEncoding.EncodeToString(seed),
			base64.URLEncoding.EncodeToString(seed),
			fmt.Sprintf("%v", seed),
			fmt.Sprintf("%#v", seed),
		)
	}
	return forms
}

// AssertNoSecret fails if s contains any encoding of k's private material.
func assertNoSecret(t *testing.T, k *PrivateKey, where, s string) {
	t.Helper()
	for _, f := range secretForms(t, k) {
		if strings.Contains(s, f) {
			t.Fatalf("%s leaks private key material", where)
		}
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	k := mustKey(t)
	path := filepath.Join(t.TempDir(), "audit.key")
	if err := WriteKeyFile(path, k); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	loaded, err := LoadKeyFile(path)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	if loaded.Public().ID() != k.Public().ID() {
		t.Fatal("loaded key differs")
	}
	sig := mustSign(t, loaded, PurposeAudit, []byte("x"))
	if err := k.Public().Verify(PurposeAudit, []byte("x"), sig); err != nil {
		t.Fatalf("signature from loaded key: %v", err)
	}
}

func TestWriteKeyFileNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.key")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeyFile(path, mustKey(t)); err == nil {
		t.Fatal("existing key file overwritten")
	}
	got, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "existing" {
		t.Fatal("existing file modified")
	}
}

func TestLoadKeyFileRejectsMalformed(t *testing.T) {
	k := mustKey(t)
	dir := t.TempDir()
	good := filepath.Join(dir, "good.key")
	if err := WriteKeyFile(good, k); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Clean(good))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"empty":     nil,
		"truncated": raw[:len(raw)-1],
		"extended":  append(bytes.Clone(raw), 0),
		"bad magic": append([]byte("X"), raw[1:]...),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, name+".key")
			if err := os.WriteFile(p, content, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadKeyFile(p)
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("got %v, want ErrInvalidKey", err)
			}
			assertNoSecret(t, k, "load error", err.Error())
		})
	}
	if _, err := LoadKeyFile(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("missing key file loaded")
	}
	if _, err := LoadKeyFile(dir); err == nil {
		t.Fatal("directory loaded as key file")
	}
}

// Invariant 2: private key material is never printed, serialized or put in errors.
func TestPrivateKeyIsRedacted(t *testing.T) {
	k := mustKey(t)
	type holder struct {
		Key  *PrivateKey
		key  *PrivateKey
		Val  PrivateKey
		val  PrivateKey
		Name string
	}
	h := holder{Key: k, key: k, Val: *k, val: *k, Name: "x"}

	outputs := map[string]string{}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		outputs["key "+verb] = fmt.Sprintf(verb, k)
		outputs["value "+verb] = fmt.Sprintf(verb, *k)
		outputs["holder "+verb] = fmt.Sprintf(verb, h)
		outputs["holder ptr "+verb] = fmt.Sprintf(verb, &h)
	}
	outputs["String"] = k.String()
	outputs["GoString"] = k.GoString()
	outputs["error"] = fmt.Errorf("wrapped: %v", k).Error()

	j, err := json.Marshal(h)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	outputs["json"] = string(j)
	if !strings.Contains(string(j), redacted) {
		t.Fatalf("json does not show the redaction marker: %s", j)
	}
	text, err := k.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	outputs["text"] = string(text)

	for where, s := range outputs {
		assertNoSecret(t, k, where, s)
	}
}

func TestSeedErrorsDoNotLeak(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcde") // 31 bytes
	_, err := NewPrivateKeyFromSeeds(seed, seed)
	if err == nil {
		t.Fatal("short seeds accepted")
	}
	for _, f := range []string{string(seed), hex.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed)} {
		if strings.Contains(err.Error(), f) {
			t.Fatal("seed leaked into error")
		}
	}
}
