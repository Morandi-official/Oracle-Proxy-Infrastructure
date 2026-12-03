// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	stdjson "encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func TestTunneledDNSFallbackRulesWithPinnedRouter(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	primary := &mDNS.Server{PacketConn: udp, Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, query *mDNS.Msg) {
		response := new(mDNS.Msg).SetReply(query)
		switch query.Question[0].Name {
		case "good.fixture.":
			response.Answer = []mDNS.RR{testDNSAddress(query.Question[0].Name, 1)}
		case "absent.fixture.":
			response.Rcode = mDNS.RcodeNameError
		case "fail.fixture.":
			response.Rcode = mDNS.RcodeServerFailure
		default:
			return // Discard to exercise the primary query deadline.
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = primary.ActivateAndServe() }()
	t.Cleanup(func() { _ = primary.Shutdown() })
	var backupQueries atomic.Int32
	backup := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		wire, err := io.ReadAll(io.LimitReader(req.Body, 4096))
		var query mDNS.Msg
		if err != nil || req.Method != http.MethodPost || req.URL.Path != "/dns-query" || query.Unpack(wire) != nil || len(query.Question) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		backupQueries.Add(1)
		response := new(mDNS.Msg).SetReply(&query)
		response.Answer = []mDNS.RR{testDNSAddress(query.Question[0].Name, 2)}
		body, _ := response.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(body)
	}))
	t.Cleanup(backup.Close)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backup.Certificate().Raw}))
	// The deployed rules are verbatim. Only the addresses, TLS trust and
	// short timeout use a loopback fixture so no test query leaves the host.
	config := map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "udp", "tag": "vpn-dns", "server": "127.0.0.1", "server_port": udp.LocalAddr().(*net.UDPAddr).Port, "detour": "test-exit"},
				{"type": "https", "tag": "vpn-dns-fallback", "server": "127.0.0.1", "server_port": backup.Listener.Addr().(*net.TCPAddr).Port,
					"path": "/dns-query", "tls": map[string]any{"enabled": true, "server_name": "127.0.0.1", "certificate": []string{cert}}, "detour": "test-exit"},
			},
			"rules": []map[string]any{
				{"action": "evaluate", "server": "vpn-dns", "timeout": "150ms"},
				{"action": "respond", "match_response": true, "response_rcode": "NOERROR"},
				{"action": "respond", "match_response": true, "response_rcode": "NXDOMAIN"},
			},
			"final": "vpn-dns-fallback", "strategy": "ipv4_only",
		},
		"outbounds": []map[string]any{{"type": "direct", "tag": "test-exit", "inet4_bind_address": "127.0.0.1"}},
	}
	data, err := stdjson.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := productContext()
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	router := service.FromContext[adapter.DNSRouter](ctx)
	if router == nil {
		t.Fatal("missing product DNS router")
	}
	for _, test := range []struct {
		name     string
		code     int
		address  byte
		fallback int32
	}{
		{"good", mDNS.RcodeSuccess, 1, 0},
		{"absent", mDNS.RcodeNameError, 0, 0},
		{"fail", mDNS.RcodeSuccess, 2, 1},
		{"silent", mDNS.RcodeSuccess, 2, 2},
	} {
		query := new(mDNS.Msg).SetQuestion(test.name+".fixture.", mDNS.TypeA)
		queryContext, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		response, err := router.Exchange(queryContext, query, adapter.DNSQueryOptions{})
		cancel()
		if err != nil || response == nil || response.Rcode != test.code {
			t.Fatalf("%s: unexpected DNS response %v (%v)", test.name, response, err)
		}
		if test.address == 0 {
			if len(response.Answer) != 0 {
				t.Fatalf("%s: NXDOMAIN gained an answer", test.name)
			}
		} else if len(response.Answer) != 1 || response.Answer[0].String() != testDNSAddress(query.Question[0].Name, test.address).String() {
			t.Fatalf("%s: resolved through the wrong resolver", test.name)
		}
		if got := backupQueries.Load(); got != test.fallback {
			t.Fatalf("%s: expected %d fallback queries, got %d", test.name, test.fallback, got)
		}
	}
}

func testDNSAddress(name string, address byte) *mDNS.A {
	return &mDNS.A{Hdr: mDNS.RR_Header{Name: name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, address)}
}
