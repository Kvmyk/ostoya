package report

import (
	"fmt"
	"io"

	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

const (
	ruleForbidden = "ostoya/forbidden-algorithm"
	ruleUnknown   = "ostoya/unknown-algorithm"
	ruleBelow     = "ostoya/below-target"
	ruleScanError = "ostoya/scan-error"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID          string    `json:"id"`
	Description sarifText `json:"shortDescription"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifInvocation struct {
	Successful bool `json:"executionSuccessful"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    sarifText         `json:"message"`
	Locations  []sarifLocation   `json:"locations"`
	Properties map[string]string `json:"properties"`
}

type sarifLocation struct {
	Logical []sarifLogical `json:"logicalLocations"`
}

type sarifLogical struct {
	Name string `json:"fullyQualifiedName"`
}

func finding(rule, severity, host, location, algorithm, message string) sarifResult {
	properties := map[string]string{"host": host}
	if algorithm != "" {
		properties["algorithm"] = algorithm
	}
	return sarifResult{
		RuleID:     rule,
		Level:      severity,
		Message:    sarifText{message},
		Locations:  []sarifLocation{{Logical: []sarifLogical{{location}}}},
		Properties: properties,
	}
}

// WriteSARIF writes the findings as SARIF 2.1.0. Ciphers and MACs do not affect
// the level, so their findings are warnings.
func (r *Report) WriteSARIF(w io.Writer) error {
	results := []sarifResult{}
	for _, a := range r.assets {
		host, name := a.state.HostID, a.name()
		for _, v := range a.result.Algorithms {
			rule, what := ruleForbidden, "forbidden"
			switch v.Status {
			case level.Forbidden:
			case level.Unknown:
				rule, what = ruleUnknown, "unknown"
			default:
				continue
			}
			severity := "warning"
			if v.AffectsLevel {
				severity = "error"
			}
			results = append(results, finding(rule, severity, host, name, v.Algorithm,
				fmt.Sprintf("%s enables the %s algorithm %s", name, what, v.Algorithm)))
		}
		if a.result.Assessed && a.result.Level < r.target {
			results = append(results, finding(ruleBelow, "warning", host, name, "",
				fmt.Sprintf("%s is at level %d, below the target level %d", name, a.result.Level, r.target)))
		}
	}
	for _, e := range r.errors {
		results = append(results, finding(ruleScanError, "error", e.Target, e.Target, "",
			fmt.Sprintf("%s: %s", e.Target, e.Message)))
	}
	return writeDocument(w, sarifLog{
		Schema:  "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{Name: "ostoya", Version: r.version, Rules: []sarifRule{
				{ruleForbidden, sarifText{"An enabled algorithm is forbidden (level 0)."}},
				{ruleUnknown, sarifText{"An enabled algorithm is not in the level table."}},
				{ruleBelow, sarifText{"A service is below the target level."}},
				{ruleScanError, sarifText{"A target or service could not be assessed."}},
			}}},
			Invocations: []sarifInvocation{{Successful: len(r.errors) == 0}},
			Results:     results,
		}},
	})
}
