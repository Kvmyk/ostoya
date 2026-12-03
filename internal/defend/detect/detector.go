package detect

import (
	"context"
	"github.com/Kvmyk/ostoya/internal/defend/event"
)

type Detection struct {
	ID             string
	EventID        string
	RuleID         string
	ContentVersion uint64
	Channel        string
	Confidence     string
	Explanation    string
	Attack         []string
	Atlas          []string
}

type Detector interface {
	Name() string
	Evaluate(context.Context, event.Event) ([]Detection, error)
}
