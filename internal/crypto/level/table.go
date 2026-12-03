// Package level assigns the levels 0 to 3 of SPEC section 7 to inventory
// results. Which algorithm belongs to which level is data, read from
// policies/crypto-levels.json.
package level

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"github.com/Kvmyk/ostoya/policies"
)

// Algorithm categories of the 'category:name[:bits]' entries in inventory.State.
const (
	SSHKex     = "ssh-kex"
	SSHCipher  = "ssh-cipher"
	SSHMAC     = "ssh-mac"
	SSHHostKey = "ssh-hostkey"
	TLSProto   = "tls-proto"
	TLSGroup   = "tls-group"
	TLSCipher  = "tls-cipher"
	CertKey    = "cert-key"
	WGPSK      = "wg-psk"
)

var categories = []string{SSHKex, SSHCipher, SSHMAC, SSHHostKey, TLSProto, TLSGroup, TLSCipher, CertKey, WGPSK}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9._@+-]+$`)

type key struct{ category, name string }

type entry struct {
	level       int
	minBits     int
	requireBits bool
}

// Info identifies the table used for a classification.
type Info struct {
	Name    string
	Version uint64
}

// Table is a loaded level table. The zero value knows no algorithm, so it
// classifies everything as unknown.
type Table struct {
	info    Info
	target  int
	entries map[key]entry
	ignored map[key]bool
}

type document struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name    string   `json:"name"`
		Version uint64   `json:"version"`
		Issued  string   `json:"issued"`
		Sources []string `json:"sources"`
	} `json:"metadata"`
	Spec struct {
		TargetLevel int `json:"targetLevel"`
		Ignored     []struct {
			Category string `json:"category"`
			Name     string `json:"name"`
		} `json:"ignored"`
		Algorithms []struct {
			Category    string `json:"category"`
			Name        string `json:"name"`
			Level       *int   `json:"level"`
			MinBits     int    `json:"minBits"`
			RequireBits bool   `json:"requireBits"`
		} `json:"algorithms"`
	} `json:"spec"`
}

// Default loads the table embedded in the binary.
func Default() (Table, error) { return Load(policies.CryptoLevels()) }

// Load parses a level table. Unknown fields, invalid levels and algorithms
// listed twice are errors.
func Load(data []byte) (Table, error) {
	var doc document
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return Table{}, fmt.Errorf("decode level table: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Table{}, errors.New("level table: data after the document")
	}
	m, s := doc.Metadata, doc.Spec
	switch {
	case doc.APIVersion != "ostoya.dev/v1" || doc.Kind != "CryptoLevels":
		return Table{}, errors.New("level table: wrong apiVersion or kind")
	case m.Name == "" || m.Version == 0 || m.Issued == "" || len(m.Sources) == 0:
		return Table{}, errors.New("level table: incomplete metadata")
	case s.TargetLevel < 1 || s.TargetLevel > 3:
		return Table{}, errors.New("level table: targetLevel must be 1 to 3")
	case s.Ignored == nil || len(s.Algorithms) == 0:
		return Table{}, errors.New("level table: ignored and algorithms are required")
	}
	t := Table{
		info:    Info{Name: m.Name, Version: m.Version},
		target:  s.TargetLevel,
		entries: map[key]entry{},
		ignored: map[key]bool{},
	}
	for _, i := range s.Ignored {
		k := key{i.Category, i.Name}
		if err := t.checkKey(k); err != nil {
			return Table{}, err
		}
		t.ignored[k] = true
	}
	for _, a := range s.Algorithms {
		k := key{a.Category, a.Name}
		if err := t.checkKey(k); err != nil {
			return Table{}, err
		}
		if a.Level == nil || *a.Level < 0 || *a.Level > 3 || a.MinBits < 0 || (a.RequireBits && a.MinBits == 0) {
			return Table{}, fmt.Errorf("level table: invalid entry %s:%s", k.category, k.name)
		}
		t.entries[k] = entry{level: *a.Level, minBits: a.MinBits, requireBits: a.RequireBits}
	}
	return t, nil
}

func (t Table) checkKey(k key) error {
	if !slices.Contains(categories, k.category) || !namePattern.MatchString(k.name) {
		return fmt.Errorf("level table: invalid category or name %q:%q", k.category, k.name)
	}
	if _, listed := t.entries[k]; listed || t.ignored[k] {
		return fmt.Errorf("level table: %s:%s is listed twice", k.category, k.name)
	}
	return nil
}

// Info returns the name and version of the table.
func (t Table) Info() Info { return t.info }

// TargetLevel is the level below which a host is reported.
func (t Table) TargetLevel() int { return t.target }

// Lookup returns the level listed for an algorithm.
func (t Table) Lookup(category, name string) (int, bool) {
	e, ok := t.entries[key{category, name}]
	return e.level, ok
}
