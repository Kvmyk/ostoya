package policy

// Profile is a crypto policy profile (SPEC section 7). Field order is the
// canonical wire order: a signed payload must be exactly the encoding/json
// output of this struct (docs/adr/0007).
//
// Algorithm names are the names of policies/crypto-levels.json, so every
// entry maps to one category:name[:bits] key of the level table.
type Profile struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   Metadata `json:"metadata"`
	Spec       Settings `json:"spec"`
}

// Metadata identifies a profile. Version increases with every release of a
// profile, across all profile names.
type Metadata struct {
	Name    string   `json:"name"`
	Version uint64   `json:"version"`
	Issued  string   `json:"issued"`
	Sources []string `json:"sources"`
}

// Settings are the desired cryptographic settings.
type Settings struct {
	// MinimumLevel is the level the best offered key exchange of each section
	// (ssh.kex, tls.groups) must reach. Level-1 fallbacks may be listed;
	// level 0 never.
	MinimumLevel int          `json:"minimumLevel"`
	TLS          TLS          `json:"tls"`
	SSH          SSH          `json:"ssh"`
	WireGuard    WireGuard    `json:"wireguard"`
	Certificates Certificates `json:"certificates"`
}

// TLS lists TLS protocol versions (tls-proto) and key exchange groups
// (tls-group), in order of preference.
type TLS struct {
	Protocols []string `json:"protocols"`
	Groups    []string `json:"groups"`
}

// SSH lists key exchange algorithms (ssh-kex) and host key algorithms
// (ssh-hostkey, e.g. ssh-ed25519), in order of preference.
type SSH struct {
	Kex      []string `json:"kex"`
	HostKeys []string `json:"hostKeys"`
}

// WireGuard settings.
type WireGuard struct {
	RequirePSK      bool `json:"requirePSK"`
	PSKRotationDays int  `json:"pskRotationDays"`
}

// Certificates settings. KeyType is a cert-key name of the level table
// (rsa, ecdsa, ed25519); KeyBits is required for rsa and ecdsa.
type Certificates struct {
	KeyType         string `json:"keyType"`
	KeyBits         int    `json:"keyBits,omitempty"`
	MaxLifetimeDays int    `json:"maxLifetimeDays"`
}
