//go:build relay_close

package main

import (
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/core/v2/server"
)

// Exercise the production build hook against a real idle loopback QUIC
// connection. No packets are sent to an outbound destination.
func TestIdleDenialClosesQUICAndRequiresNewAuthentication(t *testing.T) {
	var revoked atomic.Bool
	var generation atomic.Int32
	policy := newRelayPolicy(func(request any) (policyResponse, error) {
		switch r := request.(type) {
		case authRequest:
			if revoked.Load() || r.Password != "fixture" {
				return policyResponse{}, nil
			}
			if generation.Add(1) == 1 {
				return policyResponse{OK: true, ID: testID}, nil
			}
			return policyResponse{OK: true, ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil
		case usageRequest:
			return policyResponse{OK: r.Op == "close" || !revoked.Load()}, nil
		}
		return policyResponse{}, errors.New("unexpected request")
	})
	defer policy.shutdown()

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	fixture := httptest.NewTLSServer(nil)
	fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	relay, err := server.NewServer(&server.Config{
		TLSConfig: server.TLSConfig{Certificates: fixture.TLS.Certificates},
		Conn:      socket, Authenticator: policy, TrafficLogger: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go relay.Serve()
	connect := func() (*client.Config, error) {
		return &client.Config{ServerAddr: socket.LocalAddr(), Auth: "fixture",
			TLSConfig: client.TLSConfig{ServerName: "127.0.0.1", RootCAs: roots}}, nil
	}
	c, err := client.NewReconnectableClient(connect, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	idle, err := c.UDP()
	if err != nil {
		t.Fatal(err)
	}
	revoked.Store(true)
	closed := make(chan error, 1)
	go func() { _, _, err := idle.Receive(); closed <- err }()
	select {
	case err := <-closed:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected closure after policy rejection: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("idle QUIC connection survived denial")
	}
	// First operation discards the closed client. The next one must run
	// authentication and stay blocked while policy denies this account.
	for range 2 {
		if _, err := c.UDP(); err == nil {
			t.Fatal("revoked session was reused")
		}
	}
	revoked.Store(false)
	fresh, err := c.UDP()
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if generation.Load() != 2 || policy.LogTraffic(testID, 1, 0) {
		t.Fatal("recovery did not isolate the revoked session")
	}
}
