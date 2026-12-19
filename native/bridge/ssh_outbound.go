package bridge

import (
	"context"
	"errors"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/ssh"
)

// The pinned SSH constructor accepts any server when the pin list is empty.
// Use the same typed options for ordinary routes and the private path registry,
// but never let a supplied profile ask the engine to open a local key file.
func registerPinnedSSHOutbound(registry *outbound.Registry) {
	outbound.Register[option.SSHOutboundOptions](registry, C.TypeSSH, newPinnedSSHOutbound)
}

func newPinnedSSHOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SSHOutboundOptions) (adapter.Outbound, error) {
	if options.PrivateKeyPath != "" {
		return nil, errors.New("SSH private key path prohibited")
	}
	if len(options.HostKey) < 1 || len(options.HostKey) > 16 {
		return nil, errors.New("SSH host key required")
	}
	for _, pin := range options.HostKey {
		// One authorized key per element. The parser accepts a terminal newline
		// and otherwise silently skips or ignores additional lines.
		line := strings.TrimSpace(pin)
		if line == "" || len(pin) > 8192 || strings.ContainsAny(line, "\x00\r\n") {
			return nil, errors.New("invalid SSH host key")
		}
	}
	// The engine parses every pin and inline key before it opens a connection.
	return ssh.NewOutbound(ctx, router, logger, tag, options)
}
