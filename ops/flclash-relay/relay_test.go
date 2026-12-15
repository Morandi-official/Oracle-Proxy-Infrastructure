package main

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

const testID = "0123456789abcdef0123456789abcdef"

func TestPolicyChargesAndClosesAtBatchBoundary(t *testing.T) {
	var requests []usageRequest
	policy := newRelayPolicy(func(request any) (policyResponse, error) {
		switch request := request.(type) {
		case authRequest:
			return policyResponse{OK: request.Password == "fixture", ID: testID}, nil
		case usageRequest:
			requests = append(requests, request)
			return policyResponse{OK: true}, nil
		}
		return policyResponse{}, errors.New("unexpected fixture request")
	})
	t.Cleanup(policy.shutdown)
	if ok, id := policy.Authenticate(nil, "fixture", 0); !ok || id != testID {
		t.Fatal("valid auth rejected")
	}
	// Callbacks put upload first, while broker totals are named from the server.
	if !policy.LogTraffic(testID, maxPending-1024, 1024) || !policy.LogTraffic(testID, 100, 300) {
		t.Fatal("legitimate usage rejected")
	}
	policy.LogOnlineState(testID, false)
	want := []usageRequest{
		{Op: "check", ID: testID, RX: maxPending - 1024, TX: 1024},
		{Op: "close", ID: testID, RX: maxPending - 1024 + 100, TX: 1024 + 300},
	}
	if !reflect.DeepEqual(requests, want) || policy.LogTraffic(testID, 0, 1) {
		t.Fatalf("unexpected accounting or acceptance after close: %#v", requests)
	}
}

func TestPolicyDeniesIdleSessionWhenBrokerFails(t *testing.T) {
	closed := make(chan usageRequest, 1)
	policy := newRelayPolicy(func(request any) (policyResponse, error) {
		switch request := request.(type) {
		case authRequest:
			return policyResponse{OK: true, ID: testID}, nil
		case usageRequest:
			if request.Op == "close" {
				closed <- request
				return policyResponse{OK: false}, nil
			}
		}
		return policyResponse{}, errors.New("fixture broker unavailable")
	})
	t.Cleanup(policy.shutdown)
	if ok, _ := policy.Authenticate(nil, "fixture", 0); !ok || !policy.LogTraffic(testID, 17, 5) {
		t.Fatal("initial usage rejected")
	}
	disconnected := make(chan struct{})
	policy.OnSessionDenied(testID, func() {
		// The transport can report the disconnect before shutdown settles.
		policy.LogOnlineState(testID, false)
		close(disconnected)
	})
	select {
	case request := <-closed:
		if request.RX != 17 || request.TX != 5 || policy.LogTraffic(testID, 1, 1) {
			t.Fatal("revocation lost usage or allowed more traffic")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("idle session was not revoked")
	}
	select {
	case <-disconnected:
	case <-time.After(time.Second):
		t.Fatal("idle session was denied but its transport remained open")
	}
}

func TestPublicResolverPinsOnlyPermittedIPs(t *testing.T) {
	policy, err := newPublicOutbound(netip.MustParseAddr("11.2.3.4"), "additional.admin.example")
	if err != nil {
		t.Fatal(err)
	}
	lookups := 0
	policy.lookup = func(_ context.Context, network string, host string) ([]netip.Addr, error) {
		lookups++
		if network != "ip" || host != "fixture.example." {
			t.Fatalf("unexpected resolver request %q %q", network, host)
		}
		return []netip.Addr{
			netip.MustParseAddr("11.2.3.4"), netip.MustParseAddr("169.254.169.254"),
			netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("2606:4700:4700::1111"),
		}, nil
	}
	for _, rejected := range []string{
		"127.0.0.1:443", "10.0.0.1:53", "[::ffff:127.0.0.1]:443", "[2001:db8::2]:443",
		"[fd00::2]:443", "[2002:7f00:1::]:443", "169.254.169.254:80", "11.2.3.4:443",
		"ADDITIONAL.ADMIN.EXAMPLE.:443", defaultAdminHost + ":443",
	} {
		if _, err := policy.resolve(context.Background(), rejected); !errors.Is(err, errDestination) {
			t.Fatalf("allowed forbidden destination %q", rejected)
		}
	}
	got, err := policy.resolve(context.Background(), "Fixture.Example:443")
	want := []netip.AddrPort{netip.MustParseAddrPort("[2606:4700:4700::1111]:443")}
	if err != nil || lookups != 1 || !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected pinned destination: %v err=%v lookups=%d", got, err, lookups)
	}
}
