package schemas_test

import (
	"embed"
	"encoding/json"
	"strings"
	"testing"

	js "github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed testdata/*.json
var fixtures embed.FS

func TestContracts(t *testing.T) {
	for _, fixture := range []string{"crypto-profile", "event", "defense-content", "fast", "audit-entry", "audit-head"} {
		t.Run(fixture, func(t *testing.T) {
			name := fixture
			if name == "fast" {
				name = "defense-content"
			}
			c := js.NewCompiler()
			c.AssertFormat()
			s, err := c.Compile(name + ".json")
			if err != nil {
				t.Fatal(err)
			}
			b, err := fixtures.ReadFile("testdata/" + fixture + ".json")
			if err != nil {
				t.Fatal(err)
			}
			fresh := func() map[string]any {
				t.Helper()
				var obj map[string]any
				if err := json.Unmarshal(b, &obj); err != nil {
					t.Fatal(err)
				}
				return obj
			}
			if err := s.Validate(fresh()); err != nil {
				t.Fatal(err)
			}
			bad := func(path string, value any) {
				t.Helper()
				o := fresh()
				p := o
				keys := strings.Split(path, ".")
				for _, k := range keys[:len(keys)-1] {
					p = p[k].(map[string]any)
				}
				k := keys[len(keys)-1]
				if value == nil {
					delete(p, k)
				} else {
					p[k] = value
				}
				if err := s.Validate(o); err == nil {
					t.Errorf("accepted invalid %s", path)
				}
			}
			bad("unknown", true)
			switch fixture {
			case "event":
				bad("source.port", 65536)
				bad("http.extra", true)
				bad("timestamp", nil)
			case "crypto-profile":
				for level := 1; level <= 3; level++ {
					profile := fresh()
					profile["spec"].(map[string]any)["minimumLevel"] = level
					if err := s.Validate(profile); err != nil {
						t.Errorf("level %d: %v", level, err)
					}
				}
				bad("spec.minimumLevel", 4)
				bad("spec.minimumLevel", 0)
				bad("metadata.name", "base line")
				bad("metadata.name", "baseline@3")
				bad("metadata.sources", []any{"http://www.openssh.org/pq.html"})
				bad("spec.ssh.kex", []any{"rsa-sha2-256:1024"})
				bad("spec.certificates.keyBits", 0)
				bad("spec.certificates.keySize", 384)
				bad("metadata.signers", []any{})
				bad("spec.threshold", 1)
			case "defense-content":
				bad("metadata.threshold", 1)
				bad("spec.signers", []any{})
			case "fast":
				bad("spec.responses", map[string]any{"tempBlockTTL": "4h", "maxAutoBlocksPerMinute": 20})
				bad("spec.agentHeuristics", map[string]any{"interCommandSeconds": map[string]any{"min": 1.5, "max": 20}})
				for _, field := range []string{"responses", "agentHeuristics", "remove", "replace", "disable", "virtualPatches", "traps", "threshold", "signers"} {
					bad("spec."+field, map[string]any{})
				}
				bad("spec.sigma", []any{map[string]any{"path": "rules/a.yml", "source": "https://example.org", "license": "MIT", "confidence": "stable"}})
			case "audit-entry", "audit-head":
				bad("sig.mldsa65", nil)
				bad("sig.ed25519", "invalid!")
				bad("seq", -1)
				bad("time", "2026-12-10T00:00:00+01:00")
				bad("key_id", "abc")
				if fixture == "audit-entry" {
					bad("data", map[string]any{"nested": true})
					bad("prev", strings.Repeat("a", 64))
				}
			}
		})
	}
}
