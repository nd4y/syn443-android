// SPDX-License-Identifier: GPL-3.0-or-later
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/netbirdio/netbird/shared/management/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// Exercise the actual login path with a closed transport. Neither messages
// nor credentials are serialized in the test report.
type guardedLoginProbe struct {
	proto.ManagementServiceClient
	key          string
	unavailable  atomic.Bool
	calls        atomic.Int32
	canceled     atomic.Bool
	before       atomic.Int32
	orderFailure atomic.Bool
}

func (p *guardedLoginProbe) GetServerKey(context.Context, *proto.Empty, ...grpc.CallOption) (*proto.ServerKeyResponse, error) {
	if p.unavailable.Load() {
		return nil, status.Error(codes.Unavailable, "unavailable")
	}
	return &proto.ServerKeyResponse{Key: p.key}, nil
}

func (p *guardedLoginProbe) Login(_ context.Context, message *proto.EncryptedMessage, _ ...grpc.CallOption) (*proto.EncryptedMessage, error) {
	if len(message.Body) == 0 || p.before.Load() != 1 {
		p.orderFailure.Store(true)
	}
	p.calls.Add(1)
	if p.canceled.Swap(false) {
		return nil, status.Error(codes.Canceled, "reply lost")
	}
	return nil, status.Error(codes.PermissionDenied, "rejected")
}

func guardedManagement(t *testing.T, ctx context.Context, probe *guardedLoginProbe) *GrpcClient {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///unused.invalid:1",
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13})),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			t.Error("unexpected external dial")
			return nil, errors.New("no socket")
		}))
	if err != nil {
		t.Fatal("management test connection")
	}
	t.Cleanup(func() { _ = conn.Close() })
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal("test identity")
	}
	return &GrpcClient{ctx: ctx, conn: conn, key: private, realClient: probe}
}

func TestGuardedSetupRPC(t *testing.T) {
	for _, scenario := range []string{"preparation", "canceled", "storage", "interrupted", "concurrent", "ordinary"} {
		t.Run(scenario, func(t *testing.T) {
			server, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal("test management key")
			}
			probe := &guardedLoginProbe{key: server.PublicKey().String()}
			parent, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			ctx := WithSetupRequestGuard(parent, func() error {
				probe.before.Add(1)
				if scenario == "storage" {
					return errors.New("journal unavailable")
				}
				if scenario == "interrupted" {
					cancel()
				}
				return nil
			})
			first := guardedManagement(t, ctx, probe)
			next := guardedManagement(t, ctx, probe)
			issue := func(c *GrpcClient) codes.Code {
				_, err := c.login(&proto.LoginRequest{SetupKey: "fixture"})
				return status.Code(err)
			}
			switch scenario {
			case "preparation":
				probe.unavailable.Store(true)
				if issue(first) == codes.OK || probe.before.Load() != 0 || probe.calls.Load() != 0 {
					t.Fatal("preparation consumed admission")
				}
				probe.unavailable.Store(false)
				if issue(next) != codes.PermissionDenied {
					t.Fatal("first prepared request did not reach management")
				}
			case "canceled":
				probe.canceled.Store(true)
				if issue(first) != codes.Canceled || issue(next) != codes.InvalidArgument {
					t.Fatal("canceled registration was retried")
				}
			case "storage", "interrupted":
				if issue(first) == codes.OK || issue(next) == codes.OK ||
					probe.calls.Load() != 0 || probe.before.Load() != 1 {
					t.Fatal("uncommitted registration reached management")
				}
				return
			case "concurrent":
				var wg sync.WaitGroup
				var refused, sent atomic.Int32
				for _, c := range []*GrpcClient{first, next} {
					wg.Add(1)
					go func(c *GrpcClient) {
						defer wg.Done()
						switch issue(c) {
						case codes.PermissionDenied:
							sent.Add(1)
						case codes.InvalidArgument:
							refused.Add(1)
						}
					}(c)
				}
				wg.Wait()
				if sent.Load() != 1 || refused.Load() != 1 {
					t.Fatal("concurrent clients did not share one admission")
				}
			case "ordinary":
				if issue(first) != codes.PermissionDenied {
					t.Fatal("setup missing")
				}
				if _, err := next.login(&proto.LoginRequest{}); status.Code(err) != codes.PermissionDenied ||
					probe.before.Load() != 1 || probe.calls.Load() != 2 || probe.orderFailure.Load() {
					t.Fatal("existing identity login consumed or required setup admission")
				}
				return
			}
			if probe.calls.Load() != 1 || probe.before.Load() != 1 || probe.orderFailure.Load() {
				t.Fatal("expected exactly one journal write before the registration call")
			}
		})
	}
}
