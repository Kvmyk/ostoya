package hostcmd

import (
	"testing"

	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

// SPEC section 7 gives no level to pure ML-KEM or finite field groups. They
// stay unlisted on purpose, so a service that enables one is at level 0
// (docs/adr/0006).
var unlisted = map[string]bool{
	"MLKEM512": true, "MLKEM768": true, "MLKEM1024": true,
	"ffdhe2048": true, "ffdhe3072": true, "ffdhe4096": true, "ffdhe6144": true, "ffdhe8192": true,
}

// Every group and protocol name the plugins normalise to is known to the level
// table, or deliberately absent from it.
func TestNormalisedNamesMatchLevelTable(t *testing.T) {
	table, err := level.Default()
	if err != nil {
		t.Fatal(err)
	}
	for spelling, name := range tlsGroups {
		if _, ok := table.Lookup(level.TLSGroup, name); ok == unlisted[name] {
			t.Errorf("%s -> %s: listed = %v", spelling, name, ok)
		}
	}
	for _, p := range []string{"sslv2", "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"} {
		if _, ok := table.Lookup(level.TLSProto, TLSProtocol(p)); !ok {
			t.Errorf("protocol %s -> %s is not listed", p, TLSProtocol(p))
		}
	}
}
