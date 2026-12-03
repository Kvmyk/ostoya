// Package report renders crypto scan results as JSON, CycloneDX 1.6 CBOM and
// SARIF 2.1.0. HTML output is not implemented yet.
//
// A Report can only be built by New, which classifies every observation and
// refuses input that looks like private key material.
package report
