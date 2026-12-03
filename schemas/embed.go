// Package schemas embeds the JSON Schemas of ostoya documents.
package schemas

import _ "embed"

//go:embed crypto-levels.json
var cryptoLevels string

// CryptoLevels returns the schema of the algorithm level table.
func CryptoLevels() []byte { return []byte(cryptoLevels) }
