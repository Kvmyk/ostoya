package collect

import (
	"context"
	"github.com/Kvmyk/ostoya/internal/defend/event"
)

type Collector interface {
	Name() string
	Run(context.Context, chan<- event.Event) error
}
