package planning

import (
	"slices"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/hostcmd"
)

// TLSDialect maps canonical TLS names (inventory form: "TLSv1.3",
// "X25519MLKEM768", "CurveP256") to a service's spelling. An empty token
// means the installed software cannot use the name; the note says why.
type TLSDialect struct {
	Protocol func(name string) (token, note string)
	Group    func(name string, tls13 bool) (token, note string)
}

// TLS selects the profile's protocols and groups that the service supports,
// in profile order, and checks the best group against the minimum.
func (pl *Planner) TLS(d TLSDialect) (protocols, groups []Candidate, err error) {
	var cands []Candidate
	for _, raw := range pl.Profile.Spec.TLS.Protocols {
		name := hostcmd.TLSProtocol(raw)
		if _, err := pl.Allowed(level.TLSProto + ":" + name); err != nil {
			return nil, nil, err
		}
		token, note := d.Protocol(name)
		if token == "" {
			pl.Note("%s", note)
			continue
		}
		cands = append(cands, Candidate{Algorithm: level.TLSProto + ":" + name, Token: token})
	}
	if protocols, err = pl.Candidates(cands); err != nil {
		return nil, nil, err
	}
	if len(protocols) == 0 {
		return nil, nil, pl.Unreachable("no TLS protocol in the profile is supported")
	}
	tls13 := slices.ContainsFunc(protocols, func(c Candidate) bool { return c.Algorithm == level.TLSProto+":TLSv1.3" })

	cands = nil
	for _, raw := range pl.Profile.Spec.TLS.Groups {
		name := hostcmd.TLSGroup(raw)
		if _, err := pl.Allowed(level.TLSGroup + ":" + name); err != nil {
			return nil, nil, err
		}
		token, note := d.Group(name, tls13)
		if token == "" {
			pl.Note("%s", note)
			continue
		}
		cands = append(cands, Candidate{Algorithm: level.TLSGroup + ":" + name, Token: token})
	}
	if groups, err = pl.Candidates(cands); err != nil {
		return nil, nil, err
	}
	if err := pl.RequireBest("TLS group", groups); err != nil {
		return nil, nil, err
	}
	return protocols, groups, nil
}

// TLSPending returns the certificate obligation and the categories it
// covers.
func (pl *Planner) TLSPending() ([]plan.PendingAction, []string) {
	if a, ok := pl.CertificateAction(); ok {
		return []plan.PendingAction{a}, []string{level.CertKey}
	}
	return nil, nil
}

// TLSReplaced are the inventory categories a TLS managed file replaces.
var TLSReplaced = []string{level.TLSProto, level.TLSGroup}

// Hybrid reports whether a canonical TLS group combines ML-KEM with a
// classical group.
func Hybrid(name string) bool {
	switch name {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		return true
	}
	return false
}
