package policy

type Profile struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   Metadata `json:"metadata"`
	Spec       Settings `json:"spec"`
}

type Metadata struct {
	Name    string   `json:"name"`
	Version uint64   `json:"version"`
	Issued  string   `json:"issued"`
	Sources []string `json:"sources"`
}

type Settings struct {
	MinimumLevel int          `json:"minimumLevel"`
	TLS          TLS          `json:"tls"`
	SSH          SSH          `json:"ssh"`
	WireGuard    WireGuard    `json:"wireguard"`
	Certificates Certificates `json:"certificates"`
}

type TLS struct {
	Protocols []string `json:"protocols"`
	Groups    []string `json:"groups"`
}

type SSH struct {
	Kex      []string `json:"kex"`
	HostKeys []string `json:"hostKeys"`
}

type WireGuard struct {
	RequirePSK      bool `json:"requirePSK"`
	PSKRotationDays int  `json:"pskRotationDays"`
}

type Certificates struct {
	KeyType         string `json:"keyType"`
	MaxLifetimeDays int    `json:"maxLifetimeDays"`
}
