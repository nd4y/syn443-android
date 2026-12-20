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

// Enforce the required host pin at construction, before the first dial.
// Use the same typed options for ordinary routes and the private path registry,
// but never let a supplied profile ask the engine to open a local key file.
func registerPinnedSSHOutbound(registry *outbound.Registry) {
	outbound.Register[option.SSHOutboundOptions](registry, C.TypeSSH, newPinnedSSHOutbound)
}

// The authorized key parser can skip or ignore later lines. Allow only
// one entry per pin, including an optional terminal newline.
func validSSHHostPin(pin string) bool {
	if len(pin) > 8192 {
		return false
	}
	line := strings.TrimSpace(pin)
	return line != "" && !strings.ContainsAny(line, "\x00\r\n")
}

func newPinnedSSHOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SSHOutboundOptions) (adapter.Outbound, error) {
	if options.PrivateKeyPath != "" {
		return nil, errors.New("SSH private key path prohibited")
	}
	if len(options.HostKey) < 1 || len(options.HostKey) > 16 {
		return nil, errors.New("SSH host key required")
	}
	for _, pin := range options.HostKey {
		if !validSSHHostPin(pin) {
			return nil, errors.New("invalid SSH host key")
		}
	}
	// The engine parses every pin and inline key before it opens a connection.
	return ssh.NewOutbound(ctx, router, logger, tag, options)
}
