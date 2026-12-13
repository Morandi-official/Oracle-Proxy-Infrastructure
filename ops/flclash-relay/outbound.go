package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

const (
	maxTCPSockets      = 256
	maxUDPSockets      = 128
	maxUDPDestinations = 32
	maxDNSAddresses    = 8
	tcpFallbackDelay   = 250 * time.Millisecond
)

var (
	errDestination = errors.New("relay destination denied")
	errSocketLimit = errors.New("relay socket limit reached")
	deniedNets     = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/3"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
	globalIPv6 = netip.MustParsePrefix("2000::/3")
)

func publicIP(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || (addr.Is6() && !globalIPv6.Contains(addr)) {
		return false
	}
	for _, prefix := range deniedNets {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

type publicOutbound struct {
	local      map[netip.Addr]bool
	denyHost   string
	lookup     func(context.Context, string, string) ([]netip.Addr, error)
	dial       func(context.Context, string, string) (net.Conn, error)
	tcpPermits chan struct{}
	udpPermits chan struct{}
}

func newPublicOutbound(ip netip.Addr, denyHost string) (*publicOutbound, error) {
	local := map[netip.Addr]bool{ip: true}
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range interfaces {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			local[prefix.Addr().Unmap()] = true
		}
	}
	denyHost = normalizeHost(denyHost)
	if !validHost(denyHost) {
		return nil, errors.New("invalid admin hostname")
	}
	return &publicOutbound{
		local: local, denyHost: denyHost, lookup: net.DefaultResolver.LookupNetIP,
		dial:       (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		tcpPermits: make(chan struct{}, maxTCPSockets), udpPermits: make(chan struct{}, maxUDPSockets),
	}, nil
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func validHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (o *publicOutbound) allowed(addr netip.Addr) bool {
	return publicIP(addr) && !o.local[addr.Unmap()]
}

func (o *publicOutbound) resolve(ctx context.Context, destination string) ([]netip.AddrPort, error) {
	host, portString, err := net.SplitHostPort(destination)
	if err != nil {
		return nil, errDestination
	}
	port, err := strconv.ParseUint(portString, 10, 16)
	if err != nil || port == 0 {
		return nil, errDestination
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !o.allowed(addr) {
			return nil, errDestination
		}
		return []netip.AddrPort{netip.AddrPortFrom(addr.Unmap(), uint16(port))}, nil
	}
	host = normalizeHost(host)
	if !validHost(host) || host == o.denyHost || host == defaultAdminHost {
		return nil, errDestination
	}
	// Resolve the absolute name once. Only numeric addresses from this checked
	// response are passed to the dialer or retained for subsequent UDP writes.
	dns, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addresses, err := o.lookup(dns, "ip", host+".")
	if err != nil {
		return nil, errDestination
	}
	var allowed []netip.AddrPort
	for _, addr := range addresses {
		if o.allowed(addr) {
			allowed = append(allowed, netip.AddrPortFrom(addr.Unmap(), uint16(port)))
			if len(allowed) == maxDNSAddresses {
				break
			}
		}
	}
	if len(allowed) == 0 {
		return nil, errDestination
	}
	return allowed, nil
}

func take(permits chan struct{}) bool {
	select {
	case permits <- struct{}{}:
		return true
	default:
		return false
	}
}

type limitedTCP struct {
	net.Conn
	permits chan struct{}
	closed  sync.Once
}

func (c *limitedTCP) Close() error {
	err := c.Conn.Close()
	c.closed.Do(func() { <-c.permits })
	return err
}

func (o *publicOutbound) TCP(destination string) (net.Conn, error) {
	if !take(o.tcpPermits) {
		return nil, errSocketLimit
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addresses, err := o.resolve(ctx, destination)
	if err != nil {
		<-o.tcpPermits
		return nil, err
	}
	if len(addresses) == 1 {
		conn, err := o.dial(ctx, "tcp", addresses[0].String())
		if err != nil {
			<-o.tcpPermits
			return nil, err
		}
		return &limitedTCP{Conn: conn, permits: o.tcpPermits}, nil
	}
	return o.raceTCP(ctx, addresses)
}

// Keep the resolver's first choice, but try the other family next if present.
// Only the numeric addresses already checked by resolve may be dialed.
func (o *publicOutbound) raceTCP(ctx context.Context, addresses []netip.AddrPort) (net.Conn, error) {
	for i := 1; i < len(addresses); i++ {
		if addr := addresses[i]; addr.Addr().Is4() != addresses[0].Addr().Is4() {
			copy(addresses[2:i+1], addresses[1:i])
			addresses[1] = addr
			break
		}
	}

	type result struct {
		conn net.Conn
		err  error
	}
	// Each attempt owns one permit. An unbuffered handoff lets a late winner
	// see cancellation and close its own socket once TCP has returned.
	results := make(chan result)
	active := 0
	start := func() {
		addr := addresses[0]
		addresses = addresses[1:]
		active++
		go func() {
			conn, err := o.dial(ctx, "tcp", addr.String())
			select {
			case results <- result{conn, err}:
			case <-ctx.Done():
				if conn != nil {
					_ = conn.Close()
				}
				<-o.tcpPermits
			}
		}()
	}
	start() // TCP reserved the first permit before DNS.
	timer := time.NewTimer(tcpFallbackDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			// At capacity, keep trying serially with the original permit.
			if len(addresses) > 0 && take(o.tcpPermits) {
				start()
			}
		case r := <-results:
			if r.err == nil {
				conn := &limitedTCP{Conn: r.conn, permits: o.tcpPermits}
				if err := ctx.Err(); err != nil {
					_ = conn.Close()
					return nil, err
				}
				return conn, nil
			}
			active--
			if len(addresses) > 0 && ctx.Err() == nil {
				start() // Immediate failure reuses the same permit.
				continue
			}
			<-o.tcpPermits
			if active == 0 {
				return nil, r.err
			}
		}
	}
}

type pinnedUDP struct {
	conn    *net.UDPConn
	policy  *publicOutbound
	closed  sync.Once
	mu      sync.Mutex
	pinned  map[string]netip.AddrPort
	allowed map[netip.AddrPort]bool
}

func (o *publicOutbound) UDP(destination string) (server.UDPConn, error) {
	if !take(o.udpPermits) {
		return nil, errSocketLimit
	}
	addresses, err := o.resolve(context.Background(), destination)
	if err != nil {
		<-o.udpPermits
		return nil, err
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		<-o.udpPermits
		return nil, err
	}
	addr := addresses[0]
	return &pinnedUDP{
		conn: conn, policy: o,
		pinned: map[string]netip.AddrPort{destination: addr}, allowed: map[netip.AddrPort]bool{addr: true},
	}, nil
}

func (c *pinnedUDP) WriteTo(buf []byte, destination string) (int, error) {
	c.mu.Lock()
	addr, found := c.pinned[destination]
	if !found {
		if len(c.pinned) >= maxUDPDestinations {
			c.mu.Unlock()
			return 0, errSocketLimit
		}
		addresses, err := c.policy.resolve(context.Background(), destination)
		if err != nil {
			c.mu.Unlock()
			return 0, err
		}
		addr = addresses[0]
		c.pinned[destination] = addr
		c.allowed[addr] = true
	}
	c.mu.Unlock()
	return c.conn.WriteToUDPAddrPort(buf, addr)
}

func (c *pinnedUDP) ReadFrom(buf []byte) (int, string, error) {
	for {
		n, addr, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return 0, "", err
		}
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		c.mu.Lock()
		allowed := c.allowed[addr]
		c.mu.Unlock()
		if allowed {
			return n, addr.String(), nil
		}
	}
}

func (c *pinnedUDP) Close() error {
	err := c.conn.Close()
	c.closed.Do(func() { <-c.policy.udpPermits })
	return err
}

var _ server.Outbound = (*publicOutbound)(nil)
