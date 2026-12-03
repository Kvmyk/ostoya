package collect

import (
	"context"
	"github.com/Kvmyk/ostoya/internal/defend/event"
)

type stub struct{}

func (stub) Name() string                                  { return "" }
func (stub) Run(context.Context, chan<- event.Event) error { return nil }

var _ Collector = stub{}
