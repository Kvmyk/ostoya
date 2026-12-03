package main

import (
	"context"
	"errors"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
)

// target is a service to probe over the network, as given with --target.
type target struct {
	Kind string // "ssh" or "tls"
	Host string
	Port uint16
}

// credentials are paths to files on the controller. The scan command passes
// them on and never reads them itself.
type credentials struct {
	IdentityFile   string
	KnownHostsFile string
}

// prober observes one service without logging in. It must honor the deadline of
// the context. HostID and Service of the result may be left empty.
type prober interface {
	Probe(context.Context, target) (inventory.State, error)
}

// inspector logs in to a host and reads the state of every service it finds. It
// must honor the deadline of the context and verify the host key against the
// known hosts file. It may return states together with an error.
type inspector interface {
	Inspect(context.Context, transport.Host, credentials) ([]inventory.State, error)
}

type scanDeps struct {
	prober    prober
	inspector inspector
	now       func() time.Time
}

var errNotWired = errors.New("not available in this build: scanning is not wired in yet")

type notWired struct{}

func (notWired) Probe(context.Context, target) (inventory.State, error) {
	return inventory.State{}, errNotWired
}

func (notWired) Inspect(context.Context, transport.Host, credentials) ([]inventory.State, error) {
	return nil, errNotWired
}

func defaultDeps() scanDeps {
	return scanDeps{prober: notWired{}, inspector: notWired{}, now: time.Now}
}
