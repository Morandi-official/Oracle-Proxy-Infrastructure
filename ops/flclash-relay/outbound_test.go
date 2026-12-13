package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// Use the virtual clock and synthetic DNS answers. No test contacts a public IP.
func tcpFixture(t *testing.T, capacity int, answers ...string) *publicOutbound {
	t.Helper()
	var addresses []netip.Addr
	for _, answer := range answers {
		addresses = append(addresses, netip.MustParseAddr(answer))
	}
	lookups := 0
	o := &publicOutbound{
		tcpPermits: make(chan struct{}, capacity),
		lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			lookups++
			if lookups > 1 || network != "ip" || host != "fixture.example." {
				t.Fatalf("unexpected lookup %s %s (#%d)", network, host, lookups)
			}
			return addresses, nil
		},
	}
	t.Cleanup(func() {
		if n := len(o.tcpPermits); n != 0 {
			t.Errorf("%d TCP permits leaked", n)
		}
	})
	return o
}

func TestTCPFallbackUsesCheckedAlternateFamilyAndClosesLateSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := tcpFixture(t, 2, "2606:4700:4700::1111", "2606:4700:4700::1001", "127.0.0.1", "1.1.1.1")
		first, latePeer := net.Pipe()
		defer latePeer.Close()
		second, peer := net.Pipe()
		defer peer.Close()
		o.dial = func(ctx context.Context, network, target string) (net.Conn, error) {
			if network != "tcp" {
				t.Errorf("unexpected network %s", network)
			}
			switch target {
			case "[2606:4700:4700::1111]:443":
				<-ctx.Done()
				return first, nil // Completed just as the winner canceled us.
			case "1.1.1.1:443":
				if len(o.tcpPermits) != 2 {
					t.Error("parallel dial did not reserve a second socket")
				}
				return second, nil
			default:
				t.Errorf("unexpected dial %s", target)
				return nil, errDestination
			}
		}
		start := time.Now()
		conn, err := o.TCP("fixture.example:443")
		if err != nil || time.Since(start) != 250*time.Millisecond {
			t.Fatalf("fallback after %v: %v", time.Since(start), err)
		}
		synctest.Wait()
		latePeer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := latePeer.Read(make([]byte, 1)); err != io.EOF || len(o.tcpPermits) != 1 {
			t.Fatalf("loser still active: %v, permits %d", err, len(o.tcpPermits))
		}
		conn.Close()
		conn.Close()
	})
}

func TestTCPDeniedOrSingleAddressFailureReleasesPermit(t *testing.T) {
	o := tcpFixture(t, 1, "10.0.0.1")
	refused := errors.New("refused")
	o.dial = func(_ context.Context, _, target string) (net.Conn, error) {
		if target != "1.1.1.1:443" {
			t.Errorf("unexpected dial %s", target)
		}
		return nil, refused
	}
	if _, err := o.TCP("fixture.example:443"); err != errDestination {
		t.Fatalf("private DNS answer: %v", err)
	}
	if _, err := o.TCP("1.1.1.1:443"); err != refused {
		t.Fatalf("single numeric address: %v", err)
	}
}

func TestTCPSerialSuccessAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		capacity int
		delay    time.Duration
		retry    bool
	}{
		{"first succeeds", 2, 0, false},
		{"immediate failure", 2, 0, true},
		{"at capacity", 1, time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := tcpFixture(t, tc.capacity, "1.1.1.1", "1.0.0.1")
				socket, peer := net.Pipe()
				defer peer.Close()
				o.dial = func(_ context.Context, _, target string) (net.Conn, error) {
					if tc.retry && target == "1.1.1.1:443" {
						time.Sleep(tc.delay)
						return nil, errDestination
					}
					if (target == "1.0.0.1:443") != tc.retry {
						t.Errorf("unexpected target: %s", target)
					}
					return socket, nil
				}
				start := time.Now()
				conn, err := o.TCP("fixture.example:443")
				if err != nil || time.Since(start) != tc.delay || len(o.tcpPermits) != 1 {
					t.Fatalf("dial after %v: %v, permits %d", time.Since(start), err, len(o.tcpPermits))
				}
				if tc.capacity == 1 {
					if _, err := o.TCP("fixture.example:443"); err != errSocketLimit {
						t.Fatal("socket limit not enforced")
					}
				}
				conn.Close()
			})
		})
	}
}

func TestTCPParallelFailuresAndDeadline(t *testing.T) {
	for _, hang := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			o := tcpFixture(t, 4, "1.1.1.1", "1.0.0.1", "9.9.9.9")
			o.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
				if len(o.tcpPermits) > 2 {
					t.Error("more than two simultaneous attempts")
				}
				if hang {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				time.Sleep(time.Second)
				return nil, errDestination
			}
			start := time.Now()
			_, err := o.TCP("fixture.example:443")
			synctest.Wait()
			expected, elapsed := errDestination, 2*time.Second
			if hang {
				expected, elapsed = context.DeadlineExceeded, 5*time.Second
			}
			if !errors.Is(err, expected) || time.Since(start) != elapsed {
				t.Fatalf("dial after %v: %v", time.Since(start), err)
			}
		})
	}
}
