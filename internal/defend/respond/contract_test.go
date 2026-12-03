package respond

import (
	"context"
	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/defend/incident"
)

type stub struct{}

func (stub) Name() string                                                   { return "" }
func (stub) Propose(context.Context, incident.Incident) ([]Response, error) { return nil, nil }
func (stub) Execute(context.Context, Response) (apply.Applied, error)       { return apply.Applied{}, nil }

var _ Responder = stub{}
