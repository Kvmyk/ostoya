package inventory

type State struct {
	HostID              string
	Service             string
	Version             string
	Level               int
	Algorithms          []string
	SupportedAlgorithms []string
	PublicFingerprints  []string
}
