// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

const hostedUDPPort = 18103

// NetBird assigns the sending port dynamically. The receiver reports the
// observed port so the sender can compare it with its own userspace socket.
func hostedUDPEcho(conn net.PacketConn, receiver netip.Addr, label byte) {
	path := "endpoint." + strconv.Itoa(int(label)) + ".deliveries"
	for deliveries := 1; ; deliveries++ {
		var challenge [24 + 1]byte // Detect truncated oversized datagrams.
		n, source, err := conn.ReadFrom(challenge[:])
		if err != nil {
			return
		}
		// Record every delivery, including a duplicate, before responding.
		if os.WriteFile(path, []byte(strconv.Itoa(deliveries)), 0o600) != nil ||
			deliveries != 1 || n != 24 {
			return
		}
		raw, err := os.ReadFile("accepted")
		if err != nil || len(raw) > 15 {
			return
		}
		sender, err := netip.ParseAddr(string(raw))
		from, ok := source.(*net.UDPAddr)
		if err != nil || !sender.Is4() || !sender.IsGlobalUnicast() || sender == receiver ||
			!ok || from == nil || from.Zone != "" || from.Port < 1 || from.Port > 65535 ||
			from.AddrPort().Addr().Unmap() != sender {
			return
		}
		var reply [3 + 24]byte
		reply[0] = label
		binary.BigEndian.PutUint16(reply[1:3], uint16(from.Port))
		copy(reply[3:], challenge[:n])
		if err := conn.SetWriteDeadline(time.Now().Add(4 * time.Second)); err != nil {
			return
		}
		if written, err := conn.WriteTo(reply[:], source); err != nil || written != len(reply) {
			return
		}
	}
}

// Use one production overlay association and one datagram. Retransmission
// would obscure whether the first delivery after recovery actually worked.
func hostedUDPProbe(parent context.Context, mesh adapter.Outbound, endpoint netip.AddrPort) bool {
	if parent.Err() != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsGlobalUnicast() || endpoint.Port() != hostedUDPPort {
		return false
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	conn, err := mesh.ListenPacket(ctx, M.ParseSocksaddr(endpoint.String()))
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return false
	}
	var challenge [24]byte
	if _, err := rand.Read(challenge[:]); err != nil || ctx.Err() != nil {
		return false
	}
	if n, err := conn.WriteTo(challenge[:], net.UDPAddrFromAddrPort(endpoint)); err != nil || n != len(challenge) {
		return false
	}
	var reply [3 + 24 + 1]byte
	n, source, err := conn.ReadFrom(reply[:])
	if err != nil || ctx.Err() != nil || n != 3+len(challenge) {
		return false
	}
	from, ok := source.(*net.UDPAddr)
	local, bound := conn.LocalAddr().(*net.UDPAddr)
	return ok && from != nil && from.Zone == "" && from.AddrPort().Addr().Unmap() == endpoint.Addr() &&
		from.Port == int(endpoint.Port()) && bound && local != nil && local.Port > 0 &&
		int(binary.BigEndian.Uint16(reply[1:3])) == local.Port &&
		reply[0] == 3 && bytes.Equal(reply[3:n], challenge[:])
}
