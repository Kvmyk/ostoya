package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/report"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

const scanUsage = `Usage:
  ostoya crypto scan [flags]

Flags:
  --target kind=host[:port]  Probe a service over the network; kind is ssh or
                             tls. Repeatable.
  --inspect user@host[:port] Inspect a host over SSH as a dedicated,
                             unprivileged user (not root). Repeatable.
  --identity file            SSH private key used by --inspect.
  --known-hosts file         Known hosts file used by --inspect.
  --format json|cbom|sarif   Report format (default json).
  --out file                 Write the report to a file instead of stdout.
  --timeout duration         Time limit per target (default 30s).

Exit status: 0 everything was assessed, 1 something could not be scanned or the
report could not be written, 2 usage error.
`

var formats = map[string]func(*report.Report, io.Writer) error{
	"json":  (*report.Report).WriteJSON,
	"cbom":  (*report.Report).WriteCBOM,
	"sarif": (*report.Report).WriteSARIF,
}

var (
	hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9._:%][A-Za-z0-9._:%-]{0,253}$`)
	userPattern     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

type scanOptions struct {
	targets []target
	hosts   []transport.Host
	creds   credentials
	format  string
	out     string
	timeout time.Duration
}

func parseScan(args []string) (scanOptions, error) {
	var o scanOptions
	flags := flag.NewFlagSet("crypto scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Func("target", "", func(s string) error {
		t, err := parseTarget(s)
		o.targets = append(o.targets, t)
		return err
	})
	inspectFlags(flags, &o.hosts, &o.creds, &o.timeout)
	flags.StringVar(&o.format, "format", "json", "")
	flags.StringVar(&o.out, "out", "", "")
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	switch {
	case flags.NArg() > 0:
		return o, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	case len(o.targets)+len(o.hosts) == 0:
		return o, errors.New("nothing to scan: give --target or --inspect")
	case formats[o.format] == nil:
		return o, fmt.Errorf("unknown format %q", o.format)
	}
	return o, checkInspect(o.hosts, o.creds, o.timeout)
}

// inspectFlags registers the flags shared by the commands that log in to hosts.
func inspectFlags(flags *flag.FlagSet, hosts *[]transport.Host, creds *credentials, timeout *time.Duration) {
	flags.Func("inspect", "", func(s string) error {
		h, err := parseInspect(s)
		*hosts = append(*hosts, h)
		return err
	})
	flags.StringVar(&creds.IdentityFile, "identity", "", "")
	flags.StringVar(&creds.KnownHostsFile, "known-hosts", "", "")
	flags.DurationVar(timeout, "timeout", 30*time.Second, "")
}

func checkInspect(hosts []transport.Host, creds credentials, timeout time.Duration) error {
	switch {
	case timeout <= 0:
		return errors.New("--timeout must be positive")
	case len(hosts) > 0 && (creds.IdentityFile == "" || creds.KnownHostsFile == ""):
		return errors.New("--inspect needs --identity and --known-hosts")
	}
	return nil
}

// splitAddress splits host[:port]; IPv6 addresses with a port need brackets.
func splitAddress(s string, defaultPort uint16) (string, uint16, error) {
	var host string
	port := defaultPort
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", 0, fmt.Errorf("invalid port in %q", s)
		}
		host, port = h, uint16(n)
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		if strings.Count(host, ":") == 1 {
			return "", 0, fmt.Errorf("invalid address %q", s)
		}
	}
	if !hostNamePattern.MatchString(host) {
		return "", 0, fmt.Errorf("invalid host in %q", s)
	}
	return host, port, nil
}

func parseTarget(s string) (target, error) {
	kind, address, ok := strings.Cut(s, "=")
	defaultPort, known := map[string]uint16{"ssh": 22, "tls": 443}[kind]
	if !ok || !known {
		return target{}, errors.New("want ssh=host[:port] or tls=host[:port]")
	}
	host, port, err := splitAddress(address, defaultPort)
	return target{Kind: kind, Host: host, Port: port}, err
}

func parseInspect(s string) (transport.Host, error) {
	user, address, ok := strings.Cut(s, "@")
	if !ok || !userPattern.MatchString(user) {
		return transport.Host{}, errors.New("want user@host[:port]")
	}
	if user == "root" {
		return transport.Host{}, errors.New("root login is not allowed: use a dedicated user with limited sudo rights")
	}
	host, port, err := splitAddress(address, 22)
	if err != nil {
		return transport.Host{}, err
	}
	return transport.Host{ID: join(host, port), Address: host, Port: port, User: user}, nil
}

func join(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// collect runs every probe and inspection, each with its own time limit.
func collect(ctx context.Context, deps scanDeps, o scanOptions) ([]report.Observation, []report.ScanError) {
	var (
		observations []report.Observation
		failures     []report.ScanError
	)
	add := func(s inventory.State, source report.Source, hostID, service string) {
		if s.HostID == "" {
			s.HostID = hostID
		}
		if s.Service == "" {
			s.Service = service
		}
		observations = append(observations, report.Observation{State: s, Source: source})
	}
	fail := func(name string, err error) {
		failures = append(failures, report.ScanError{Target: name, Message: err.Error()})
	}
	for _, t := range o.targets {
		limited, cancel := context.WithTimeout(ctx, o.timeout)
		state, err := deps.prober.Probe(limited, t)
		cancel()
		if err != nil {
			fail(join(t.Host, t.Port), fmt.Errorf("probe %s: %w", t.Kind, err))
			continue
		}
		add(state, report.SourceProbe, join(t.Host, t.Port), t.Kind)
	}
	for _, h := range o.hosts {
		limited, cancel := context.WithTimeout(ctx, o.timeout)
		states, err := deps.inspector.Inspect(limited, h, o.creds)
		cancel()
		if err != nil {
			fail(h.ID, fmt.Errorf("inspect: %w", err))
		} else if len(states) == 0 {
			fail(h.ID, errors.New("inspect: no service found"))
		}
		for _, s := range states {
			add(s, report.SourceInspect, h.ID, "unknown")
		}
	}
	return observations, failures
}

func runScan(ctx context.Context, deps scanDeps, args []string, stdout, stderr io.Writer) int {
	o, err := parseScan(args)
	if errors.Is(err, flag.ErrHelp) {
		return write(stdout, scanUsage, 0)
	}
	if err != nil {
		return write(stderr, "ostoya: "+report.SanitizeMessage(err.Error())+"\n\n"+scanUsage, 2)
	}
	table, err := level.Default()
	if err != nil {
		return failure(stderr, err)
	}
	observations, failures := collect(ctx, deps, o)
	result, err := report.New(report.Input{
		Version:      version,
		Time:         deps.now(),
		Table:        table,
		Observations: observations,
		Errors:       failures,
	})
	if err != nil {
		return failure(stderr, fmt.Errorf("no report written: %w", err))
	}
	var rendered bytes.Buffer
	if err := formats[o.format](result, &rendered); err != nil {
		return failure(stderr, err)
	}
	if o.out == "" {
		_, err = stdout.Write(rendered.Bytes())
	} else {
		err = writeFile(o.out, rendered.Bytes())
	}
	if err != nil {
		return failure(stderr, fmt.Errorf("write report: %w", err))
	}
	code := 0
	for _, e := range result.Errors() {
		code = write(stderr, "ostoya: "+e.Target+": "+e.Message+"\n", 1)
	}
	return code
}

func failure(stderr io.Writer, err error) int {
	return write(stderr, "ostoya: "+report.SanitizeMessage(err.Error())+"\n", 1)
}

// writeFile replaces path atomically with a file only the owner can read:
// reports describe the weaknesses of hosts.
func writeFile(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".ostoya-report-*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(f.Name()))
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
