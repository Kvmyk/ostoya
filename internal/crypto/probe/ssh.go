package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
)

const probeTimeout = 15 * time.Second

type SSHResult struct {
	Banner string
	KEXINIT
}

func ProbeSSH(ctx context.Context, address string) (SSHResult, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return SSHResult{}, fmt.Errorf("dial SSH: %w", err)
	}
	return readSSH(ctx, conn)
}

func readSSH(ctx context.Context, c net.Conn) (SSHResult, error) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline := time.Now().Add(probeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := c.SetDeadline(deadline); err != nil {
		return SSHResult{}, fmt.Errorf("set SSH deadline: %w", err)
	}
	if _, err := io.WriteString(c, "SSH-2.0-Ostoya\r\n"); err != nil {
		return SSHResult{}, fmt.Errorf("write SSH identification: %w", err)
	}
	r := bufio.NewReader(c)
	banner, err := readBanner(r)
	if err != nil {
		return SSHResult{}, err
	}
	var header [4]byte
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return SSHResult{}, fmt.Errorf("read SSH header: %w", err)
	}
	size := binary.BigEndian.Uint32(header[:])
	if size < 12 || size > maxPacket-4 {
		return SSHResult{}, errPacket
	}
	frame := make([]byte, 4+size)
	copy(frame, header[:])
	if _, err = io.ReadFull(r, frame[4:]); err != nil {
		return SSHResult{}, fmt.Errorf("read SSH offers: %w", err)
	}
	offers, err := parseKEXINIT(frame)
	if err != nil {
		return SSHResult{}, err
	}
	return SSHResult{Banner: banner, KEXINIT: offers}, nil
}

func readBanner(r *bufio.Reader) (string, error) {
	for total := 0; total < 8192; {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return "", fmt.Errorf("read SSH identification: %w", err)
		}
		total += len(line)
		s := string(line)
		if !strings.HasPrefix(s, "SSH-") {
			continue
		}
		s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
		version, ok := strings.CutPrefix(s, "SSH-2.0-")
		if !ok {
			version, ok = strings.CutPrefix(s, "SSH-1.99-")
		}
		if !ok || len(line) > 255 || version == "" || version[0] == ' ' || strings.IndexFunc(s, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
			return "", errors.New("invalid SSH identification")
		}
		return s, nil
	}
	return "", errors.New("SSH preamble too long")
}

func (r SSHResult) Algorithms() []string {
	var result []string
	add := func(prefix string, lists ...[]string) {
		for _, list := range lists {
			for _, s := range list {
				result = append(result, prefix+":"+s)
			}
		}
	}
	for _, s := range r.Kex {
		switch s {
		case "ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com":
			continue
		}
		add("ssh-kex", []string{s})
	}
	add("ssh-hostkey", r.HostKeys)
	add("ssh-cipher", r.Ciphers.ClientToServer, r.Ciphers.ServerToClient)
	add("ssh-mac", r.MACs.ClientToServer, r.MACs.ServerToClient)
	slices.Sort(result)
	return slices.Compact(result)
}
