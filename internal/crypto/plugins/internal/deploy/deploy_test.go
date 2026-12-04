package deploy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	dt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/deploytest"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

const path = "/etc/svc/ostoya/svc.conf"

var (
	host   = transport.Host{ID: "h1", Address: "h1", User: "ostoya"}
	target = Target{Service: "svc", File: managed.File{
		Path:     path,
		Template: "# Managed by Ostoya\nlist %s\n",
		Lists:    []managed.List{{Separator: ",", Vocabulary: []string{"a", "b"}}},
	}}
)

func change() plan.Change {
	return plan.Change{ID: "h1/svc", HostID: "h1", Service: "svc", Path: path, After: []byte("# Managed by Ostoya\nlist a\n")}
}

func absent() *transporttest.Fake {
	f := &transporttest.Fake{Responses: map[string]transport.Result{}}
	pt.ManagedAbsent(f, path)
	return f
}

// present answers the managed file check with content.
func present(content string) *transporttest.Fake {
	f := &transporttest.Fake{Responses: map[string]transport.Result{}}
	chain := []string{"/", "/etc", "/etc/svc", "/etc/svc/ostoya", path}
	var out strings.Builder
	for _, p := range chain[:4] {
		out.WriteString(p + "|directory|0|755|4096\n")
	}
	out.WriteString(path + "|regular file|0|644|27\n")
	stat := transport.Command{Path: "/usr/bin/stat", Args: append([]string{"-c", "%n|%F|%u|%a|%s", "--"}, chain...)}
	grep := transport.Command{Path: "/usr/bin/grep", Args: []string{"-c", "-v", "-x", "-E", "-e", "# Managed by Ostoya", "-e", "list (a|b)(,(a|b))*", "--", path}}
	head := transport.Command{Path: "/usr/bin/head", Args: []string{"-c", "16385", "--", path}}
	f.Responses[stat.String()] = transport.Result{Stdout: []byte(out.String())}
	f.Responses[grep.String()] = transport.Result{Stdout: []byte("0\n"), ExitCode: 1}
	f.Responses[head.String()] = transport.Result{Stdout: []byte(content)}
	return f
}

func TestApplyDeploysValidChange(t *testing.T) {
	old := "# Managed by Ostoya\nlist b\n"
	replace := change()
	replace.Exists, replace.Before = true, []byte(old)
	for name, c := range map[string]struct {
		conn   *transporttest.Fake
		change plan.Change
	}{"create": {absent(), change()}, "replace": {present(old), replace}} {
		d := &dt.Fake{Applied: apply.Applied{ApplyID: dt.ApplyID}}
		a, err := Apply(context.Background(), d, c.conn, target, host, c.change)
		if err != nil || a.ApplyID != dt.ApplyID || len(d.Deployed) != 1 {
			t.Errorf("%s: Apply = %+v, %v, deployed %d", name, a, err, len(d.Deployed))
		}
		for _, cmd := range c.conn.Calls() {
			if cmd.Sudo {
				t.Errorf("%s: re-validation used sudo: %s", name, cmd)
			}
		}
	}
}

// Invalid changes never reach the host or the deployer.
func TestApplyRejectsInvalidChange(t *testing.T) {
	for name, edit := range map[string]func(*plan.Change){
		"service":        func(c *plan.Change) { c.Service = "other" },
		"host":           func(c *plan.Change) { c.HostID = "h2" },
		"id":             func(c *plan.Change) { c.ID = "h2/svc" },
		"path":           func(c *plan.Change) { c.Path = "/etc/passwd" },
		"no path":        func(c *plan.Change) { c.Path = "" },
		"empty after":    func(c *plan.Change) { c.After = nil },
		"foreign after":  func(c *plan.Change) { c.After = []byte("# Managed by Ostoya\nlist a\ninclude /tmp/x\n") },
		"unknown name":   func(c *plan.Change) { c.After = []byte("# Managed by Ostoya\nlist z\n") },
		"foreign before": func(c *plan.Change) { c.Exists, c.Before = true, []byte("x\n") },
		"ghost before":   func(c *plan.Change) { c.Before = []byte("# Managed by Ostoya\nlist b\n") },
	} {
		c := change()
		edit(&c)
		d, f := &dt.Fake{}, absent()
		_, err := Apply(context.Background(), d, f, target, host, c)
		if !errors.Is(err, plugins.ErrInvalidChange) || len(d.Deployed) != 0 || len(f.Calls()) != 0 {
			t.Errorf("%s: err = %v, deployed %d, commands %d", name, err, len(d.Deployed), len(f.Calls()))
		}
	}
}

// A managed file that differs from what was planned is never overwritten.
func TestApplyRejectsStaleBefore(t *testing.T) {
	b := []byte("# Managed by Ostoya\nlist b\n")
	replace := change()
	replace.Exists, replace.Before = true, b
	for name, c := range map[string]struct {
		conn   *transporttest.Fake
		change plan.Change
		want   error
	}{
		"appeared":    {present(string(b)), change(), plugins.ErrStaleChange},
		"disappeared": {absent(), replace, plugins.ErrStaleChange},
		"modified":    {present("# Managed by Ostoya\nlist a,b\n"), replace, plugins.ErrStaleChange},
		"unreadable":  {&transporttest.Fake{}, change(), plugins.ErrManagedFile},
	} {
		d := &dt.Fake{}
		_, err := Apply(context.Background(), d, c.conn, target, host, c.change)
		if !errors.Is(err, c.want) || len(d.Deployed) != 0 {
			t.Errorf("%s: err = %v, deployed %d", name, err, len(d.Deployed))
		}
	}
}

func TestApplyAndRollbackWithoutDeployer(t *testing.T) {
	if _, err := Apply(context.Background(), nil, absent(), target, host, change()); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Errorf("Apply = %v", err)
	}
	if err := Rollback(context.Background(), nil, target, host, apply.Applied{}); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Errorf("Rollback = %v", err)
	}
}

func TestApplyKeepsDeployError(t *testing.T) {
	boom := errors.New("boom")
	d := &dt.Fake{DeployErr: boom, Applied: apply.Applied{ApplyID: dt.ApplyID}}
	a, err := Apply(context.Background(), d, absent(), target, host, change())
	if !errors.Is(err, boom) || a.ApplyID != dt.ApplyID {
		t.Errorf("Apply = %+v, %v", a, err)
	}
}

func TestRollback(t *testing.T) {
	good := apply.Applied{HostID: "h1", Service: "svc", Path: path, ApplyID: dt.ApplyID}
	d := &dt.Fake{}
	if err := Rollback(context.Background(), d, target, host, good); err != nil || len(d.Restored) != 1 {
		t.Fatalf("Rollback = %v, restored %d", err, len(d.Restored))
	}
	for name, edit := range map[string]func(*apply.Applied){
		"host":    func(a *apply.Applied) { a.HostID = "h2" },
		"service": func(a *apply.Applied) { a.Service = "other" },
		"path":    func(a *apply.Applied) { a.Path = "/etc/passwd" },
		"id":      func(a *apply.Applied) { a.ApplyID = "../x" },
	} {
		a := good
		edit(&a)
		d := &dt.Fake{}
		if err := Rollback(context.Background(), d, target, host, a); !errors.Is(err, plugins.ErrInvalidChange) || len(d.Restored) != 0 {
			t.Errorf("%s: Rollback = %v, restored %d", name, err, len(d.Restored))
		}
	}
	boom := errors.New("boom")
	if err := Rollback(context.Background(), &dt.Fake{RestoreErr: boom}, target, host, good); !errors.Is(err, boom) {
		t.Errorf("Rollback = %v", err)
	}
}

func TestRetry(t *testing.T) {
	n := 0
	err := Retry(context.Background(), time.Second, time.Millisecond, func(context.Context) error {
		if n++; n < 3 {
			return errors.New("not yet")
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Errorf("Retry = %v after %d", err, n)
	}
	boom := errors.New("boom")
	err = Retry(context.Background(), 20*time.Millisecond, time.Millisecond, func(context.Context) error { return boom })
	if !errors.Is(err, plugins.ErrUnhealthy) || !errors.Is(err, boom) {
		t.Errorf("Retry = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = Retry(ctx, time.Hour, time.Hour, func(context.Context) error { return boom })
	if !errors.Is(err, plugins.ErrUnhealthy) {
		t.Errorf("Retry = %v", err)
	}
}
