package schemas_test

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/defend/event"
)

func TestTypedFixtureRoundTrip(t *testing.T) {
	for path, model := range map[string]any{"crypto-profile": new(policy.Profile), "event": new(event.Event)} {
		t.Run(path, func(t *testing.T) {
			fixture, err := os.ReadFile("testdata/" + path + ".json")
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(fixture, model); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(model)
			if err != nil {
				t.Fatal(err)
			}
			var want, got any
			if err := json.Unmarshal(fixture, &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(encoded, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("fixture changed during round trip: %s", encoded)
			}
		})
	}
}
