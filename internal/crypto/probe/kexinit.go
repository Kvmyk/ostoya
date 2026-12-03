package probe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

const maxPacket = 64 * 1024

var errPacket = errors.New("invalid SSH KEXINIT packet")

type DirectionalOffers struct{ ClientToServer, ServerToClient []string }
type KEXINIT struct {
	Kex, HostKeys                         []string
	Ciphers, MACs, Compression, Languages DirectionalOffers
	FirstKEXPacketFollows                 bool
}

// parseKEXINIT consumes one complete, unencrypted RFC 4253 packet, including padding.
func parseKEXINIT(frame []byte) (KEXINIT, error) {
	var k KEXINIT
	if len(frame) < 16 || len(frame) > maxPacket || len(frame)%8 != 0 || int64(binary.BigEndian.Uint32(frame)) != int64(len(frame))-4 {
		return k, errPacket
	}
	pad := int(frame[4])
	end := len(frame) - pad
	if pad < 4 || end < 22 || frame[5] != 20 {
		return k, errPacket
	}
	body := frame[22:end] // Message number and 16-byte cookie precede the lists.
	lists := []*[]string{&k.Kex, &k.HostKeys, &k.Ciphers.ClientToServer, &k.Ciphers.ServerToClient, &k.MACs.ClientToServer, &k.MACs.ServerToClient, &k.Compression.ClientToServer, &k.Compression.ServerToClient, &k.Languages.ClientToServer, &k.Languages.ServerToClient}
	for i, out := range lists {
		if len(body) < 4 {
			return KEXINIT{}, errPacket
		}
		n := binary.BigEndian.Uint32(body)
		body = body[4:]
		if uint64(n) > uint64(len(body)) {
			return KEXINIT{}, errPacket
		}
		field := body[:n]
		body = body[n:]
		if len(field) == 0 {
			if i < 8 {
				return KEXINIT{}, errPacket
			}
			continue
		}
		for _, name := range bytes.Split(field, []byte{','}) {
			if len(name) == 0 || len(name) > 64 || bytes.IndexFunc(name, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
				return KEXINIT{}, errPacket
			}
		}
		*out = strings.Split(string(field), ",")
	}
	if len(body) != 5 || binary.BigEndian.Uint32(body[1:]) != 0 {
		return KEXINIT{}, errPacket
	}
	k.FirstKEXPacketFollows = body[0] != 0
	return k, nil
}
