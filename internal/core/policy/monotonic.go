package policy

import (
	"fmt"
	"slices"

	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

// span is the best and weakest level of one algorithm list.
type span struct{ best, weakest int }

// spans returns the level span per list, judged with the current level
// table. An entry the table does not know (or now forbids) counts as level
// 0, which can only make an old profile look weaker, never stricter.
func spans(t level.Table, p Profile) map[string]span {
	out := map[string]span{}
	for _, l := range lists(p) {
		s := span{best: 0, weakest: 3}
		for _, name := range l.names {
			lv := 0
			if v := judge(t, l.category+":"+name); v.Status == level.Allowed {
				lv = v.Level
			}
			s.best, s.weakest = max(s.best, lv), min(s.weakest, lv)
		}
		if len(l.names) == 0 {
			s = span{}
		}
		out[l.field] = s
	}
	cert := span{}
	if key := certKey(t, p.Spec.Certificates); key != "" {
		if v := judge(t, key); v.Status == level.Allowed {
			cert = span{best: v.Level, weakest: v.Level}
		}
	}
	out["certificates"] = cert
	return out
}

var spanFields = []string{"ssh.kex", "tls.groups", "ssh.hostKeys", "tls.protocols", "certificates"}

// violations lists every way cand is weaker than base (invariants 1 and 12).
// what names base in the messages. An identical payload has none. Messages
// contain only validated names and numbers.
func violations(t level.Table, base Profile, baseDigest string, cand Profile, candDigest, what string) []string {
	if baseDigest == candDigest {
		return nil
	}
	var out []string
	add := func(format string, args ...any) {
		out = append(out, fmt.Sprintf(format, args...)+" ("+what+")")
	}
	bm, cm := base.Metadata, cand.Metadata
	switch {
	case cm.Version < bm.Version:
		add("version %d is older than %s@%d", cm.Version, bm.Name, bm.Version)
	case cm.Version == bm.Version:
		add("version %d equals %s@%d but the content differs", cm.Version, bm.Name, bm.Version)
	}
	b, c := base.Spec, cand.Spec
	if c.MinimumLevel < b.MinimumLevel {
		add("minimumLevel %d is below %d", c.MinimumLevel, b.MinimumLevel)
	}
	bs, cs := spans(t, base), spans(t, cand)
	for _, f := range spanFields {
		if cs[f].weakest < bs[f].weakest {
			add("weakest %s entry is level %d, was %d", f, cs[f].weakest, bs[f].weakest)
		}
		if cs[f].best < bs[f].best {
			add("best %s entry is level %d, was %d", f, cs[f].best, bs[f].best)
		}
	}
	for _, proto := range c.TLS.Protocols {
		if !slices.Contains(b.TLS.Protocols, proto) {
			add("TLS protocol %s is added", proto)
		}
	}
	if b.WireGuard.RequirePSK && !c.WireGuard.RequirePSK {
		add("WireGuard preshared keys are no longer required")
	}
	if c.WireGuard.PSKRotationDays > b.WireGuard.PSKRotationDays {
		add("WireGuard preshared key rotation is every %d days, was %d", c.WireGuard.PSKRotationDays, b.WireGuard.PSKRotationDays)
	}
	if c.Certificates.MaxLifetimeDays > b.Certificates.MaxLifetimeDays {
		add("certificate lifetime is %d days, was %d", c.Certificates.MaxLifetimeDays, b.Certificates.MaxLifetimeDays)
	}
	if c.Certificates.KeyType == b.Certificates.KeyType && c.Certificates.KeyBits < b.Certificates.KeyBits {
		add("certificate %s keys are %d bits, were %d", c.Certificates.KeyType, c.Certificates.KeyBits, b.Certificates.KeyBits)
	}
	return out
}
