package level_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	js "github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Kvmyk/ostoya/internal/crypto/level"
	"github.com/Kvmyk/ostoya/policies"
	"github.com/Kvmyk/ostoya/schemas"
)

func compiled(t *testing.T) *js.Schema {
	t.Helper()
	doc, err := js.UnmarshalJSON(bytes.NewReader(schemas.CryptoLevels()))
	if err != nil {
		t.Fatal(err)
	}
	c := js.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("mem:///crypto-levels.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("mem:///crypto-levels.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func document(t *testing.T) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(policies.CryptoLevels(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// The invalid documents must be rejected both by the schema and by the loader.
func TestTableContract(t *testing.T) {
	schema := compiled(t)
	if err := schema.Validate(document(t)); err != nil {
		t.Fatal(err)
	}
	spec := func(d map[string]any) map[string]any { return d["spec"].(map[string]any) }
	first := func(d map[string]any) map[string]any { return spec(d)["algorithms"].([]any)[0].(map[string]any) }
	cases := map[string]func(map[string]any){
		"unknown field":    func(d map[string]any) { d["extra"] = true },
		"wrong kind":       func(d map[string]any) { d["kind"] = "CryptoProfile" },
		"level too high":   func(d map[string]any) { first(d)["level"] = 4 },
		"negative level":   func(d map[string]any) { first(d)["level"] = -1 },
		"missing level":    func(d map[string]any) { delete(first(d), "level") },
		"unknown category": func(d map[string]any) { first(d)["category"] = "ssh-other" },
		"empty name":       func(d map[string]any) { first(d)["name"] = "" },
		"empty table":      func(d map[string]any) { spec(d)["algorithms"] = []any{} },
		"missing target":   func(d map[string]any) { delete(spec(d), "targetLevel") },
		"no sources":       func(d map[string]any) { d["metadata"].(map[string]any)["sources"] = []any{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			d := document(t)
			mutate(d)
			if err := schema.Validate(d); err == nil {
				t.Error("schema accepted the document")
			}
			b, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := level.Load(b); err == nil {
				t.Error("Load accepted the document")
			}
		})
	}
}

func TestLoadRejectsAmbiguousInput(t *testing.T) {
	d := document(t)
	spec := d["spec"].(map[string]any)
	list := spec["algorithms"].([]any)
	spec["algorithms"] = append(list, list[0])
	duplicated, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]string{
		"duplicate entry": string(duplicated),
		"trailing data":   string(policies.CryptoLevels()) + "{}",
		"not json":        "levels: []",
	} {
		if _, err := level.Load([]byte(input)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// SPEC section 7 names these explicitly.
func TestDefaultTableFollowsSpec(t *testing.T) {
	table := defaultTable(t)
	for algorithm, want := range map[string]int{
		"tls-group:SecP384r1MLKEM1024":                 3,
		"tls-group:X25519MLKEM768":                     2,
		"tls-group:X25519":                             1,
		"tls-group:CurveP256":                          1,
		"tls-group:CurveP384":                          1,
		"tls-proto:TLSv1.0":                            0,
		"tls-proto:TLSv1.1":                            0,
		"ssh-kex:mlkem1024nistp384-sha384":             3,
		"ssh-kex:mlkem768x25519-sha256":                2,
		"ssh-kex:sntrup761x25519-sha512":               2,
		"ssh-kex:sntrup761x25519-sha512@openssh.com":   2,
		"ssh-kex:curve25519-sha256":                    1,
		"ssh-kex:diffie-hellman-group1-sha1":           0,
		"ssh-kex:diffie-hellman-group14-sha256":        0,
		"ssh-kex:diffie-hellman-group-exchange-sha256": 0,
		"ssh-hostkey:ssh-rsa":                          0,
		"ssh-mac:hmac-sha1":                            0,
	} {
		category, name, _ := strings.Cut(algorithm, ":")
		got, ok := table.Lookup(category, name)
		if !ok || got != want {
			t.Errorf("%s = %d (known %v), want %d", algorithm, got, ok, want)
		}
	}
	if table.TargetLevel() != 2 {
		t.Errorf("target level = %d, want 2", table.TargetLevel())
	}
}
