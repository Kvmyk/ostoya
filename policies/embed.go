// Package policies embeds the policy data files shipped with ostoya.
package policies

import _ "embed"

//go:embed crypto-levels.json
var cryptoLevels string

// CryptoLevels returns the table that assigns a level to each algorithm.
func CryptoLevels() []byte { return []byte(cryptoLevels) }
