package sshd

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	dt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/deploytest"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

func kexChange(t *testing.T, h transport.Host, kex ...string) plan.Change {
	t.Helper()
	after, err := managedFile.Render(kex)
	if err != nil {
		t.Fatal(err)
	}
	return plan.Change{ID: h.ID + "/sshd", HostID: h.ID, Service: Name, Path: ManagedPath, After: after}
}

func TestApplyAndRollbackUseDeployer(t *testing.T) {
	f := &transporttest.Fake{Responses: map[string]transport.Result{}}
	pt.ManagedAbsent(f, ManagedPath)
	d := &dt.Fake{Applied: apply.Applied{HostID: host.ID, Service: Name, Path: ManagedPath, ApplyID: dt.ApplyID}}
	p := New(f, WithDeployer(d))
	a, err := p.Apply(context.Background(), host, kexChange(t, host, "mlkem768x25519-sha256"))
	if err != nil || len(d.Deployed) != 1 {
		t.Fatalf("Apply = %v, deployed %d", err, len(d.Deployed))
	}
	if err := p.Rollback(context.Background(), host, a); err != nil || len(d.Restored) != 1 {
		t.Fatalf("Rollback = %v, restored %d", err, len(d.Restored))
	}
}

// kexServer answers every connection with an identification line and a
// KEXINIT offering kex.
func kexServer(t *testing.T, kex ...string) transport.Host {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	body := append([]byte{20}, make([]byte, 16)...)
	for _, list := range []string{strings.Join(kex, ","), "ssh-ed25519", "c", "c", "m", "m", "none", "none", "", ""} {
		body = binary.BigEndian.AppendUint32(body, uint32(len(list))) // #nosec G115 -- short test list.
		body = append(body, list...)
	}
	body = append(body, 0, 0, 0, 0, 0)
	pad := 8 - (len(body)+5)%8
	if pad < 4 {
		pad += 8
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(body)+pad+1)) // #nosec G115 -- short test packet.
	frame = append(frame, byte(pad))                                     // #nosec G115 -- pad is below 16.
	frame = append(append(frame, body...), make([]byte, pad)...)
	reply := append([]byte("SSH-2.0-Test\r\n"), frame...)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write(reply)
			_, _ = c.Read(make([]byte, 64))
			_ = c.Close()
		}
	}()
	addr, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return transport.Host{ID: "lab", Address: addr, Port: uint16(n), User: "ostoya"}
}

func TestVerify(t *testing.T) {
	want := []string{"mlkem768x25519-sha256", "curve25519-sha256"}
	login := func() *transporttest.Fake {
		return &transporttest.Fake{Responses: map[string]transport.Result{loginCheck.String(): {}}}
	}
	check := func(conn *transporttest.Fake, offered ...string) error {
		h := kexServer(t, offered...)
		p := New(conn)
		p.window, p.interval = 500*time.Millisecond, 10*time.Millisecond
		return p.Verify(context.Background(), h, kexChange(t, h, want...))
	}

	f := login()
	if err := check(f, "mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"); err != nil {
		t.Fatalf("Verify = %v", err)
	}
	if calls := f.Calls(); len(calls) != 1 || calls[0].Sudo {
		t.Errorf("login check commands = %v", calls)
	}
	for name, offered := range map[string][]string{
		"extra":   {"mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group14-sha256"},
		"missing": {"curve25519-sha256"},
		"order":   {"curve25519-sha256", "mlkem768x25519-sha256"},
	} {
		if err := check(login(), offered...); !errors.Is(err, plugins.ErrUnhealthy) {
			t.Errorf("%s: Verify = %v", name, err)
		}
	}
	// A matching offer is not enough: a new session must authenticate.
	refused := errors.New("authentication refused")
	if err := check(&transporttest.Fake{OpenErr: refused}, want...); !errors.Is(err, refused) {
		t.Errorf("refused login: Verify = %v", err)
	}
	if err := check(&transporttest.Fake{}, want...); !errors.Is(err, plugins.ErrUnhealthy) {
		t.Errorf("failing command: Verify = %v", err)
	}
}
