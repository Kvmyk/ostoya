package wireguard

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

var (
	host   = transport.Host{ID: "lab", Address: "wg-a", User: "ostoya"}
	wgShow = transport.Command{Path: "/usr/bin/wg", Args: []string{"show"}, Sudo: true}
)

func labFake(t *testing.T, dir string) *transporttest.Fake {
	return pt.Fake(t, "testdata/"+dir, []pt.Fixture{
		{Command: transport.Command{Path: "/usr/bin/wg", Args: []string{"--version"}}, File: "wg-version.stdout"},
		{Command: wgShow, File: "wg-show.stdout"},
	})
}

func TestInspectLabWithoutPSK(t *testing.T) {
	for _, dir := range []string{"wg-a", "wg-b"} {
		st, err := New(labFake(t, dir)).Inspect(context.Background(), host)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		if st.Service != "wireguard" || st.Version != "wireguard-tools v1.0.20210914" || st.Level != 0 {
			t.Errorf("%s: service %q version %q level %d", dir, st.Service, st.Version, st.Level)
		}
		if !slices.Equal(st.Algorithms, []string{"wg-psk:absent"}) {
			t.Errorf("%s: Algorithms = %q", dir, st.Algorithms)
		}
		if len(st.PublicFingerprints) != 1 || !strings.HasPrefix(st.PublicFingerprints[0], "wg0:") {
			t.Errorf("%s: fingerprints = %q", dir, st.PublicFingerprints)
		}
	}
}

const twoPeers = `interface: wg0
  public key: 84FffrQgqDhjG4LdRz7uWkDXd8H9W2yriGLOZuCxujE=
  private key: (hidden)
  listening port: 51820

peer: gxJR8OVzcYrTiWd2CKbkomwk/O9e+IRCBph6b/UUonw=
  preshared key: (hidden)
  allowed ips: 10.77.0.2/32

peer: Ql0Ll3zM5mJcRJ5vXo3E7mQ1TzQ0yL0uY4nX9C7mF0s=
%s  allowed ips: 10.77.0.3/32
`

func TestPSKMustCoverEveryPeer(t *testing.T) {
	for psk, want := range map[string]string{
		"  preshared key: (hidden)\n": "wg-psk:present",
		"":                            "wg-psk:absent",
	} {
		f := labFake(t, "wg-a")
		f.Responses[wgShow.String()] = transporttest.Stdout(strings.Replace(twoPeers, "%s", psk, 1))
		st, err := New(f).Inspect(context.Background(), host)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(st.Algorithms, []string{want}) {
			t.Errorf("Algorithms = %q, want %s", st.Algorithms, want)
		}
	}
}

// Invariant 2: unmasked private or pre-shared keys are rejected without
// being stored or quoted.
func TestUnmaskedKeysAreRejected(t *testing.T) {
	unmasked := "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	for _, line := range []string{"  private key: " + unmasked, "  preshared key: " + unmasked} {
		f := labFake(t, "wg-a")
		f.Responses[wgShow.String()] = transporttest.Stdout("interface: wg0\n" + line + "\n")
		st, err := New(f).Inspect(context.Background(), host)
		if !errors.Is(err, ErrUnmaskedKey) {
			t.Fatalf("error = %v, want ErrUnmaskedKey", err)
		}
		if strings.Contains(err.Error(), unmasked) || st.PublicFingerprints != nil {
			t.Fatal("unmasked key leaked")
		}
	}
}

// The plugin only ever runs "wg --version" and "sudo wg show": never the
// subcommands that print keys.
func TestOnlyMaskedShowIsRun(t *testing.T) {
	f := labFake(t, "wg-a")
	if _, err := New(f).Inspect(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	if _, err := New(f).Detect(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		switch c.String() {
		case "/usr/bin/wg --version", "sudo -n -- /usr/bin/wg show":
		default:
			t.Errorf("unexpected command %q", c)
		}
	}
}

func TestNoPrivateKeyMaterialInStateOrErrors(t *testing.T) {
	f := labFake(t, "wg-a")
	pt.PoisonOutputs(f)
	st, err := New(f).Inspect(context.Background(), host)
	pt.AssertNoKeyMaterial(t, st, err)
}

func TestDetect(t *testing.T) {
	if ok, err := New(labFake(t, "wg-b")).Detect(context.Background(), host); err != nil || !ok {
		t.Fatalf("Detect = %v, %v", ok, err)
	}
	if ok, err := New(&transporttest.Fake{}).Detect(context.Background(), host); err != nil || ok {
		t.Fatalf("Detect without wg = %v, %v", ok, err)
	}
	f := labFake(t, "wg-a")
	f.Responses[wgShow.String()] = transport.Result{}
	if ok, err := New(f).Detect(context.Background(), host); err != nil || ok {
		t.Fatalf("Detect without interfaces = %v, %v", ok, err)
	}
}

func FuzzParseShow(f *testing.F) {
	f.Add([]byte(twoPeers))
	f.Fuzz(func(t *testing.T, b []byte) {
		ifaces, err := parseShow(b)
		if err != nil {
			return
		}
		for _, i := range ifaces {
			if i.peersWithPSK > i.peers {
				t.Fatalf("more PSKs than peers: %+v", i)
			}
		}
	})
}
