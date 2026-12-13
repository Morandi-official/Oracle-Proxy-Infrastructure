package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

const (
	defaultAdminHost   = "vpn-admin.morandi.dpdns.org"
	maxServerSendBytes = 72_000_000 / 8
	maxServerRecvBytes = 72_000_000 / 8
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	listen, err := netip.ParseAddrPort(os.Getenv("FLCLASH_RELAY_LISTEN"))
	if err != nil || !listen.Addr().Is4() || listen.Port() == 0 {
		return errors.New("FLCLASH_RELAY_LISTEN must be a numeric IPv4 socket")
	}
	public, err := netip.ParseAddr(os.Getenv("FLCLASH_RELAY_PUBLIC_IPV4"))
	if err != nil || !public.Is4() || !publicIP(public) {
		return errors.New("FLCLASH_RELAY_PUBLIC_IPV4 must be a public IPv4 address")
	}
	policyPath := os.Getenv("FLCLASH_RELAY_POLICY_SOCKET")
	if !filepath.IsAbs(policyPath) {
		return errors.New("FLCLASH_RELAY_POLICY_SOCKET must be an absolute path")
	}
	adminHost := os.Getenv("FLCLASH_RELAY_DENY_HOST")
	if adminHost == "" {
		adminHost = defaultAdminHost
	}
	outbound, err := newPublicOutbound(public, adminHost)
	if err != nil {
		return fmt.Errorf("initialize outbound policy: %w", err)
	}
	certPath := os.Getenv("FLCLASH_RELAY_CERT")
	keyPath := os.Getenv("FLCLASH_RELAY_KEY")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load relay TLS key pair: %w", err)
	}
	var currentCert atomic.Pointer[tls.Certificate]
	currentCert.Store(&cert)
	packetConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		return fmt.Errorf("bind relay UDP listener: %w", err)
	}
	defer packetConn.Close()
	policy := newRelayPolicy(unixPolicy{path: policyPath}.call)
	relay, err := server.NewServer(&server.Config{
		TLSConfig: server.TLSConfig{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return currentCert.Load(), nil
		}},
		Conn:          packetConn,
		Authenticator: policy,
		TrafficLogger: policy,
		Outbound:      outbound,
		QUICConfig: server.QUICConfig{
			// At 72 Mbps and 350 ms RTT one flight is ~3 MiB. Let a single
			// upload start without waiting for window growth. Keep the total
			// credit per connection capped at 8 MiB, including parallel streams.
			InitialStreamReceiveWindow:     4 << 20,
			MaxStreamReceiveWindow:         8 << 20,
			InitialConnectionReceiveWindow: 8 << 20,
			MaxConnectionReceiveWindow:     8 << 20,
			MaxIncomingStreams:             64,
			MaxIdleTimeout:                 15 * time.Second,
		},
		UDPIdleTimeout: 30 * time.Second,
		BandwidthConfig: server.BandwidthConfig{
			MaxTx: maxServerSendBytes,
			MaxRx: maxServerRecvBytes,
		},
	})
	if err != nil {
		return fmt.Errorf("start Hysteria2 core: %w", err)
	}
	defer relay.Close()
	defer policy.shutdown()
	serve := make(chan error, 1)
	go func() { serve <- relay.Serve() }()
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signals)
	log.Print("FLCLASH_RELAY_READY")
	for {
		select {
		case err := <-serve:
			return fmt.Errorf("serve Hysteria2: %w", err)
		case sig := <-signals:
			if sig != syscall.SIGHUP {
				return nil
			}
			cert, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				log.Printf("relay TLS reload failed: %v", err)
				continue
			}
			currentCert.Store(&cert)
		}
	}
}
