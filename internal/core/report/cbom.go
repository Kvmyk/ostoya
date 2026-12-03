package report

import (
	"crypto/rand"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

type bom struct {
	Format       string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     bomMetadata     `json:"metadata"`
	Components   []bomComponent  `json:"components"`
	Dependencies []bomDependency `json:"dependencies"`
}

type bomMetadata struct {
	Timestamp string        `json:"timestamp"`
	Tools     bomTools      `json:"tools"`
	Props     []bomProperty `json:"properties"`
}

type bomTools struct {
	Components []bomComponent `json:"components"`
}

type bomComponent struct {
	Type       string               `json:"type"`
	Ref        string               `json:"bom-ref,omitempty"`
	Name       string               `json:"name"`
	Version    string               `json:"version,omitempty"`
	Crypto     *bomCryptoProperties `json:"cryptoProperties,omitempty"`
	Properties []bomProperty        `json:"properties,omitempty"`
}

type bomCryptoProperties struct {
	AssetType string       `json:"assetType"`
	Algorithm *bomAlgo     `json:"algorithmProperties,omitempty"`
	Protocol  *bomProtocol `json:"protocolProperties,omitempty"`
	Material  *bomMaterial `json:"relatedCryptoMaterialProperties,omitempty"`
}

type bomAlgo struct {
	Primitive    string `json:"primitive"`
	ParameterSet string `json:"parameterSetIdentifier,omitempty"`
}

type bomProtocol struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

// bomMaterial deliberately has no field for a key value.
type bomMaterial struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type bomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type bomDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// WriteCBOM writes a CycloneDX 1.6 cryptography bill of materials. Services are
// application components that depend on the cryptographic assets they enable.
func (r *Report) WriteCBOM(w io.Writer) error {
	serial, err := newUUID()
	if err != nil {
		return err
	}
	doc := bom{
		Format:       "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + serial,
		Version:      1,
		Metadata: bomMetadata{
			Timestamp: r.time.Format(time.RFC3339),
			Tools:     bomTools{Components: []bomComponent{{Type: "application", Name: "ostoya", Version: r.version}}},
			Props: []bomProperty{
				{"ostoya:levelsTable", r.table.Name + "@" + strconv.FormatUint(r.table.Version, 10)},
				{"ostoya:scanErrors", strconv.Itoa(len(r.errors))},
			},
		},
		Components:   []bomComponent{},
		Dependencies: []bomDependency{},
	}
	shared := map[string]bomComponent{}
	seen := map[string]int{}
	for _, a := range r.assets {
		ref := "service:" + a.name() + "/" + string(a.source)
		seen[ref]++
		if n := seen[ref]; n > 1 {
			ref += "#" + strconv.Itoa(n)
		}
		doc.Components = append(doc.Components, serviceComponent(ref, a))
		uses := []string{}
		for _, v := range a.result.Algorithms {
			if v.Status == level.Ignored {
				continue
			}
			c := cryptoComponent(v)
			shared[c.Ref] = c
			uses = append(uses, c.Ref)
		}
		for _, fp := range a.state.PublicFingerprints {
			c := bomComponent{Type: "cryptographic-asset", Ref: "key:" + fp, Name: fp, Crypto: &bomCryptoProperties{
				AssetType: "related-crypto-material",
				Material:  &bomMaterial{Type: "public-key", ID: fp},
			}}
			shared[c.Ref] = c
			uses = append(uses, c.Ref)
		}
		slices.Sort(uses)
		doc.Dependencies = append(doc.Dependencies, bomDependency{Ref: ref, DependsOn: uses})
	}
	for _, ref := range slices.Sorted(maps.Keys(shared)) {
		doc.Components = append(doc.Components, shared[ref])
	}
	return writeDocument(w, doc)
}

func serviceComponent(ref string, a asset) bomComponent {
	return bomComponent{Type: "application", Ref: ref, Name: a.state.Service, Version: a.state.Version, Properties: []bomProperty{
		{"ostoya:host", a.state.HostID},
		{"ostoya:source", string(a.source)},
		{"ostoya:assessed", strconv.FormatBool(a.result.Assessed)},
		{"ostoya:level", strconv.Itoa(a.result.Level)},
		{"ostoya:weakestAccepted", strconv.Itoa(a.result.WeakestAccepted)},
	}}
}

func cryptoComponent(v level.Verdict) bomComponent {
	value := "unknown"
	if v.Status != level.Unknown {
		value = strconv.Itoa(v.Level)
	}
	c := bomComponent{Type: "cryptographic-asset", Ref: "crypto:" + v.Algorithm, Name: v.Name, Properties: []bomProperty{
		{"ostoya:category", v.Category},
		{"ostoya:level", value},
		{"ostoya:status", string(v.Status)},
	}}
	if v.Name == "" {
		c.Name = v.Algorithm
	}
	_, size, _ := strings.Cut(strings.TrimPrefix(v.Algorithm, v.Category+":"), ":")
	switch v.Category {
	case level.TLSProto:
		version, tls := strings.CutPrefix(v.Name, "TLSv")
		protocol := &bomProtocol{Type: "other", Version: v.Name}
		if tls {
			if version == "1" {
				version = "1.0"
			}
			protocol = &bomProtocol{Type: "tls", Version: version}
		}
		c.Crypto = &bomCryptoProperties{AssetType: "protocol", Protocol: protocol}
	case level.WGPSK:
		c.Name = "WireGuard preshared key " + v.Name
		c.Crypto = &bomCryptoProperties{AssetType: "protocol", Protocol: &bomProtocol{Type: "other"}}
	default:
		c.Crypto = &bomCryptoProperties{AssetType: "algorithm", Algorithm: &bomAlgo{Primitive: primitive(v), ParameterSet: size}}
	}
	return c
}

// primitive names the CycloneDX primitive of an algorithm. Anything the level
// table does not know stays "unknown".
func primitive(v level.Verdict) string {
	if v.Status == level.Unknown {
		return "unknown"
	}
	name := strings.ToLower(v.Name)
	switch v.Category {
	case level.SSHKex, level.TLSGroup:
		if strings.Contains(name, "mlkem") || strings.Contains(name, "sntrup") {
			return "kem"
		}
		return "key-agree"
	case level.SSHHostKey, level.CertKey:
		return "signature"
	case level.SSHMAC:
		return "mac"
	case level.SSHCipher:
		if strings.Contains(name, "gcm") || strings.Contains(name, "poly1305") {
			return "ae"
		}
		return "block-cipher"
	}
	return "other"
}

// newUUID returns a random (version 4) UUID.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate serial number: %w", err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
