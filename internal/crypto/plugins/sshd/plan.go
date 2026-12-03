package sshd

import (
	_ "embed"
	"slices"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/planning"
)

//go:embed templates/50-ostoya.conf
var fileTemplate string

// ManagedPath is the drop-in file Ostoya writes (SPEC section 9). sshd uses
// the first value it reads for a keyword, so the host's sshd_config must
// include sshd_config.d/*.conf before setting KexAlgorithms itself.
const ManagedPath = "/etc/ssh/sshd_config.d/50-ostoya.conf"

// kexVocabulary lists the key exchange names that may appear in the
// managed file: the hybrid and classical names of the level table that
// OpenSSH implements. Level 0 names are never written.
var kexVocabulary = []string{
	"mlkem1024nistp384-sha384",
	"mlkem768x25519-sha256",
	"mlkem768nistp256-sha256",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
}

var managedFile = managed.File{
	Path:     ManagedPath,
	Template: fileTemplate,
	Lists:    []managed.List{{Separator: ",", Vocabulary: kexVocabulary}},
}

// kexSince is the first OpenSSH release that implements a key exchange.
// "ssh -Q kex" on the host must list the name as well; the version check
// also covers an ssh client that is newer than sshd.
//
// Sources: https://www.openssh.org/releasenotes.html (7.4: curve25519-sha256;
// 8.5: sntrup761x25519-sha512@openssh.com; 9.9: mlkem768x25519-sha256 and the
// sntrup761x25519-sha512 alias), https://www.openssh.org/pq.html.
var kexSince = map[string]planning.Version{
	"mlkem768x25519-sha256":              {Major: 9, Minor: 9},
	"sntrup761x25519-sha512":             {Major: 9, Minor: 9},
	"sntrup761x25519-sha512@openssh.com": {Major: 8, Minor: 5},
	"curve25519-sha256":                  {Major: 7, Minor: 4},
	"curve25519-sha256@libssh.org":       {Major: 6, Minor: 5},
	"ecdh-sha2-nistp256":                 {Major: 5, Minor: 7},
	"ecdh-sha2-nistp384":                 {Major: 5, Minor: 7},
	"ecdh-sha2-nistp521":                 {Major: 5, Minor: 7},
}

func planSSHD(s inventory.State, p policy.Profile) ([]plan.Change, error) {
	pl, err := planning.New(Name, s, p)
	if err != nil {
		return nil, err
	}
	openssh, ok := planning.ParseVersion(s.Version, "OpenSSH_")
	if !ok {
		return nil, pl.Unreachable("the OpenSSH version is unknown")
	}
	var candidates []planning.Candidate
	for _, name := range p.Spec.SSH.Kex {
		if _, err := pl.Allowed(level.SSHKex + ":" + name); err != nil {
			return nil, err
		}
		since, known := kexSince[name]
		switch {
		case !slices.Contains(kexVocabulary, name):
			pl.Note("%s cannot be configured by Ostoya", name)
		case !slices.Contains(s.SupportedAlgorithms, level.SSHKex+":"+name):
			pl.Note("%s is not listed by ssh -Q kex", name)
		case known && !openssh.AtLeast(since.Major, since.Minor, 0):
			pl.Note("%s needs OpenSSH %d.%d or later", name, since.Major, since.Minor)
		default:
			candidates = append(candidates, planning.Candidate{Algorithm: level.SSHKex + ":" + name, Token: name})
		}
	}
	kex, err := pl.Candidates(candidates)
	if err != nil {
		return nil, err
	}
	if err := pl.RequireBest("key exchange", kex); err != nil {
		return nil, err
	}

	var actions []plan.PendingAction
	var pending []string
	if a, ok, err := hostKeyAction(pl, s, p); err != nil {
		return nil, err
	} else if ok {
		actions = append(actions, a)
		pending = append(pending, level.SSHHostKey)
	}
	projected, err := pl.Project([]string{level.SSHKex}, pending, kex)
	if err != nil {
		return nil, err
	}
	return pl.FileChange(managedFile, [][]string{planning.Tokens(kex)}, projected, actions)
}

// hostKeyAction compares the host key algorithms sshd serves with a loaded
// key against the profile. K2 does not restrict HostKeyAlgorithms: clients
// and Ostoya's own transport pin host keys by type, so dropping a type can
// lock them out. A difference is a pending action for K4, which generates
// keys on the host and switches clients over in a coordinated way.
func hostKeyAction(pl *planning.Planner, s inventory.State, p policy.Profile) (plan.PendingAction, bool, error) {
	var want []string
	for _, name := range p.Spec.SSH.HostKeys {
		// Profiles name host keys either as in the level table
		// ("ssh-ed25519") or by key type ("ed25519").
		alg := name
		if _, err := pl.Allowed(level.SSHHostKey + ":" + alg); err != nil {
			alg = "ssh-" + name
			if _, err2 := pl.Allowed(level.SSHHostKey + ":" + alg); err2 != nil {
				return plan.PendingAction{}, false, err
			}
		}
		want = append(want, alg)
	}
	var served []string
	for _, a := range s.Algorithms {
		if rest, ok := strings.CutPrefix(a, level.SSHHostKey+":"); ok {
			name, _, _ := strings.Cut(rest, ":")
			served = append(served, name)
		}
	}
	forbidden := pl.Rejected(level.SSHHostKey)
	var missing, extra []string
	for _, w := range want {
		if !slices.Contains(served, w) {
			missing = append(missing, w)
		}
	}
	for _, sv := range served {
		if len(want) > 0 && !slices.Contains(want, sv) {
			extra = append(extra, sv)
		}
	}
	if len(missing) == 0 && len(extra) == 0 && !forbidden {
		return plan.PendingAction{}, false, nil
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "no loaded host key serves "+strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		parts = append(parts, "sshd also offers "+strings.Join(extra, ", "))
	}
	if forbidden && len(extra) == 0 {
		parts = append(parts, "sshd offers a forbidden host key algorithm")
	}
	detail := strings.Join(parts, "; ")
	if len(want) > 0 {
		detail += "; the profile requires " + strings.Join(want, ", ")
	}
	return plan.PendingAction{
		Kind:   plan.ActionSSHHostKey,
		Detail: detail + ". Generate host keys on the host and restrict HostKeyAlgorithms once clients trust them (K4)",
	}, true, nil
}
