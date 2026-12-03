package detect

import (
	"context"
	"github.com/Kvmyk/ostoya/internal/defend/event"
)

type stub struct{}

func (stub) Name() string                                               { return "" }
func (stub) Evaluate(context.Context, event.Event) ([]Detection, error) { return nil, nil }

var _ Detector = stub{}
