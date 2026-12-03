package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func packet() []byte {
	payload := append([]byte{20}, make([]byte, 16)...)
	for _, s := range []string{"curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha1", "none", "none", "", ""} {
		nameLen := len(s)
		if nameLen < 0 || nameLen > 64 {
			return nil
		}
		payload = binary.BigEndian.AppendUint32(payload, uint32(nameLen))
		payload = append(payload, s...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	padding := 4 + (8-(5+len(payload)+4)%8)%8
	length := 1 + len(payload) + padding
	if length < 0 || length > math.MaxUint16 {
		return nil
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(length))
	frame = append(frame, byte(padding))
	frame = append(frame, payload...)
	return append(frame, make([]byte, padding)...)
}

func TestKEXINIT(t *testing.T) {
	frame := packet()
	k, err := parseKEXINIT(frame)
	if err != nil || !slices.Equal(k.Ciphers.ServerToClient, []string{"aes256-ctr"}) {
		t.Fatalf("%+v %v", k, err)
	}
	for i := 0; i < len(frame); i++ {
		if _, err := parseKEXINIT(frame[:i]); err == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
	for _, offset := range []int{0, 3, 4, 5, 22} {
		bad := bytes.Clone(frame)
		bad[offset] = 255
		if _, err := parseKEXINIT(bad); err == nil {
			t.Fatalf("accepted corruption at %d", offset)
		}
	}
}

func FuzzParseKEXINIT(f *testing.F) {
	p := packet()
	for _, s := range [][]byte{p, p[:4], p[:len(p)-1], {255, 255, 255, 255}, append(bytes.Repeat([]byte{255}, 24), p[24:]...)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseKEXINIT(b) })
}

func TestSSHStopsAtOffers(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	done := make(chan error, 1)
	go func() {
		r := bufio.NewReader(server)
		line, e := r.ReadString('\n')
		if e == nil && line != "SSH-2.0-Ostoya\r\n" {
			e = io.ErrUnexpectedEOF
		}
		if e == nil {
			for _, b := range append([]byte("notice\r\nSSH-2.0-fixture\r\n"), packet()...) {
				if _, e = server.Write([]byte{b}); e != nil {
					break
				}
			}
		}
		if e == nil {
			_, e = r.ReadByte()
			if errors.Is(e, io.EOF) {
				e = nil
			} else if e == nil {
				e = io.ErrUnexpectedEOF
			}
		}
		done <- e
	}()
	got, err := readSSH(t.Context(), client)
	if err != nil || got.Banner != "SSH-2.0-fixture" || !slices.Contains(got.Algorithms(), "ssh-mac:hmac-sha1") {
		t.Fatalf("%+v %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestSSHBoundsAndCancellation(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		c, s := net.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		go func() {
			defer func() { _ = s.Close() }()
			_, _ = bufio.NewReader(s).ReadString('\n')
			if oversized {
				_, _ = io.WriteString(s, strings.Repeat("x", 9000))
			} else {
				cancel()
			}
		}()
		_, err := readSSH(ctx, c)
		cancel()
		if err == nil {
			t.Fatal("expected error")
		}
	}
}
