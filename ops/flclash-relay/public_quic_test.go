package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/apernet/quic-go"
)

// The release runner receives only the public certificate digest over known-hosts
// checked SSH. No subscription, device keys or proxy traffic are needed.
func TestInstalledPublicQUIC(t *testing.T) {
	pin := os.Getenv("FLCLASH_PUBLIC_PIN")
	if pin == "" {
		t.Skip("release check only")
	}
	addr, err := netip.ParseAddr(os.Getenv("FLCLASH_PUBLIC_IP"))
	if err != nil || !addr.Is4() || !publicIP(addr) {
		t.Fatal("invalid relay address")
	}
	const sni = "oracle-flclash-relay.invalid"
	config := &tls.Config{
		ServerName: sni, NextProtos: []string{"h3"},
		// Self-signed leaf: explicitly verify pin, name and validity instead
		// of asking the system CA pool to trust an internal certificate.
		InsecureSkipVerify: true,
		VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) == 0 {
				return errors.New("missing certificate")
			}
			leaf := c.PeerCertificates[0]
			digest := sha256.Sum256(leaf.Raw)
			now := time.Now()
			if hex.EncodeToString(digest[:]) != pin || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return errors.New("unexpected relay certificate")
			}
			return leaf.VerifyHostname(sni)
		},
	}
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		conn, err := quic.DialAddr(ctx, netip.AddrPortFrom(addr, 8443).String(), config, nil)
		cancel()
		if err == nil {
			_ = conn.CloseWithError(0, "")
			t.Log("FLCLASH_PUBLIC_QUIC_TLS=PASS")
			return
		}
	}
	t.Fatal("public QUIC handshake did not verify")
}
