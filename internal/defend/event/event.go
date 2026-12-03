package event

import (
	"net/netip"
	"time"
)

type Event struct {
	Timestamp time.Time         `json:"timestamp"`
	Host      string            `json:"host"`
	Service   string            `json:"service"`
	Source    *Source           `json:"source,omitempty"`
	User      string            `json:"user,omitempty"`
	Action    string            `json:"action"`
	Outcome   string            `json:"outcome"`
	HTTP      *HTTP             `json:"http,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	Process   string            `json:"process,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	Raw       string            `json:"raw,omitempty"`
}

type Source struct {
	IP   netip.Addr `json:"ip"`
	Port *uint16    `json:"port,omitempty"`
}

type HTTP struct {
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Status int    `json:"status,omitempty"`
}
