package inventory

type State struct {
	HostID              string
	Service             string
	Version             string
	Level               int
	Algorithms          []string
	SupportedAlgorithms []string
	PublicFingerprints  []string

	// ManagedFile is the file Ostoya writes for the service, as found by
	// Inspect. It is input for Plan and is not part of reports.
	ManagedFile ManagedFile `json:"-"`
	// Peers is the number of WireGuard peers. Zero for other services.
	Peers int `json:"-"`
}

// ManagedStatus is the outcome of reading a managed file.
type ManagedStatus string

// Managed file statuses. Only ManagedAbsent and ManagedPresent allow a plan.
const (
	// ManagedNotInspected: Inspect did not look at the file.
	ManagedNotInspected ManagedStatus = ""
	// ManagedAbsent: the file does not exist and its directories are safe.
	ManagedAbsent ManagedStatus = "absent"
	// ManagedPresent: the file is safe and holds only Ostoya's template.
	ManagedPresent ManagedStatus = "present"
	// ManagedUnsafe: the file or a parent directory is a symbolic link, not
	// owned by root, writable by group or others, not a regular file or
	// too large.
	ManagedUnsafe ManagedStatus = "unsafe"
	// ManagedForeign: the file holds content Ostoya did not write. The
	// content is not read off the host and is never reported.
	ManagedForeign ManagedStatus = "foreign"
	// ManagedUnavailable: the host lacks a tool needed for a safe read.
	ManagedUnavailable ManagedStatus = "unavailable"
)

// ManagedFile describes the file Ostoya manages for a service. Content is
// set only for ManagedPresent and contains only public directives.
type ManagedFile struct {
	Path    string
	Status  ManagedStatus
	Content []byte
}
