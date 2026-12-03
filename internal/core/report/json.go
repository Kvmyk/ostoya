package report

import (
	"io"
	"time"

	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

type jsonReport struct {
	APIVersion  string      `json:"apiVersion"`
	Kind        string      `json:"kind"`
	Tool        jsonTool    `json:"tool"`
	Time        string      `json:"time"`
	LevelsTable jsonTable   `json:"levelsTable"`
	TargetLevel int         `json:"targetLevel"`
	Assets      []jsonAsset `json:"assets"`
	Errors      []ScanError `json:"errors"`
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonTable struct {
	Name    string `json:"name"`
	Version uint64 `json:"version"`
}

type jsonAsset struct {
	HostID              string          `json:"hostID"`
	Service             string          `json:"service"`
	Version             string          `json:"version"`
	Source              Source          `json:"source"`
	Level               int             `json:"level"`
	WeakestAccepted     int             `json:"weakestAccepted"`
	Assessed            bool            `json:"assessed"`
	Algorithms          []level.Verdict `json:"algorithms"`
	SupportedAlgorithms []string        `json:"supportedAlgorithms"`
	PublicFingerprints  []string        `json:"publicFingerprints"`
}

// WriteJSON writes the native ostoya report.
func (r *Report) WriteJSON(w io.Writer) error {
	doc := jsonReport{
		APIVersion:  "ostoya.dev/v1",
		Kind:        "CryptoScanReport",
		Tool:        jsonTool{Name: "ostoya", Version: r.version},
		Time:        r.time.Format(time.RFC3339),
		LevelsTable: jsonTable{Name: r.table.Name, Version: r.table.Version},
		TargetLevel: r.target,
		Assets:      []jsonAsset{},
		Errors:      r.errorList(),
	}
	for _, a := range r.assets {
		doc.Assets = append(doc.Assets, jsonAsset{
			HostID:              a.state.HostID,
			Service:             a.state.Service,
			Version:             a.state.Version,
			Source:              a.source,
			Level:               a.result.Level,
			WeakestAccepted:     a.result.WeakestAccepted,
			Assessed:            a.result.Assessed,
			Algorithms:          append([]level.Verdict{}, a.result.Algorithms...),
			SupportedAlgorithms: a.state.SupportedAlgorithms,
			PublicFingerprints:  a.state.PublicFingerprints,
		})
	}
	return writeDocument(w, doc)
}
