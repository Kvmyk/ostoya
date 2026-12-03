package respond

import (
	"context"
	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/defend/incident"
	"time"
)

type Response struct {
	ID         string
	IncidentID string
	HostID     string
	Target     string
	Action     string
	ExpiresAt  time.Time
}

type Responder interface {
	Name() string
	Propose(context.Context, incident.Incident) ([]Response, error)
	Execute(context.Context, Response) (apply.Applied, error)
}
