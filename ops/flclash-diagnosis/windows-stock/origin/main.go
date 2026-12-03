// The Windows stock-app fixture runs one WireGuard peer and one synthetic
// HTTP origin. Its only real sockets listen on IPv4 loopback.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	loopback       = "127.0.0.1"
	targetIP       = "198.18.0.2"
	clientIP       = "198.18.0.1"
	targetAddress  = targetIP + ":18090"
	downloadSize   = 4 << 20
	uploadSize     = 1 << 20
	udpReceiveSize = 7 << 20 // Matches wireguard-go's Windows standard socket setup.
	maxRequests    = 16      // Per direction, including unsuccessful attempts.
	fixtureTimeout = 8 * time.Minute
)

// A zero-port bind reserves an ephemeral port atomically on loopback. The
// default WireGuard bind listens on every interface, including IPv6.
type loopbackBind struct {
	mu            sync.Mutex
	sock          *net.UDPConn
	port          uint16
	receiveBuffer atomic.Int64
	datagrams     atomic.Uint64
	received      atomic.Uint64
	readErrors    atomic.Uint64
}

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sock != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	if err := sock.SetReadBuffer(udpReceiveSize); err != nil {
		sock.Close()
		return nil, 0, err
	}
	b.receiveBuffer.Store(-1)
	if raw, err := sock.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			if size, err := receiveBufferSize(fd); err == nil {
				b.receiveBuffer.Store(int64(size))
			}
		})
	}
	b.sock = sock
	b.port = sock.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		size, addr, err := sock.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				b.readErrors.Add(1)
			}
			return 0, err
		}
		b.datagrams.Add(1)
		b.received.Add(uint64(size))
		sizes[0] = size
		endpoints[0] = &conn.StdNetEndpoint{AddrPort: addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, b.port, nil
}

func (b *loopbackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sock == nil {
		return nil
	}
	err := b.sock.Close()
	b.sock = nil
	return err
}

func (b *loopbackBind) Send(packets [][]byte, endpoint conn.Endpoint) error {
	addr, ok := endpoint.(*conn.StdNetEndpoint)
	if !ok || addr.Addr().String() != loopback {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	sock := b.sock
	b.mu.Unlock()
	if sock == nil {
		return net.ErrClosed
	}
	for _, packet := range packets {
		if _, err := sock.WriteToUDPAddrPort(packet, addr.AddrPort); err != nil {
			return err
		}
	}
	return nil
}

func (*loopbackBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil || addr.Addr().String() != loopback {
		return nil, conn.ErrWrongEndpointType
	}
	return &conn.StdNetEndpoint{AddrPort: addr}, nil
}

func (*loopbackBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("loopback fixture does not support socket marks")
	}
	return nil
}

func (*loopbackBind) BatchSize() int { return 1 }

func main() {
	profilePath := flag.String("profile", "", "new scratch path for the temporary subscription profile")
	readyPath := flag.String("ready", "", "new scratch path for the readiness receipt")
	flag.Parse()
	if *profilePath == "" || *readyPath == "" || flag.NArg() != 0 {
		log.Fatal("both -profile and -ready are required")
	}
	if err := run(*profilePath, *readyPath); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(profilePath, readyPath string) error {
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	bench := &benchmark{payload: make([]byte, downloadSize)}
	if _, err := rand.Read(bench.payload); err != nil {
		return err
	}
	bench.digest = fmt.Sprintf("%x", sha256.Sum256(bench.payload))

	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(targetIP)}, nil, 1280)
	if err != nil {
		return err
	}
	bind := &loopbackBind{}
	peer := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	defer peer.Close()
	wgConfig := fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s/32\n", serverKey.Bytes(), clientKey.PublicKey().Bytes(), clientIP)
	if err := peer.IpcSet(wgConfig); err != nil {
		return errors.New("fixture peer configuration failed")
	}
	if err := peer.Up(); err != nil {
		return fmt.Errorf("start fixture peer: %w", err)
	}
	tunnelListener, err := stack.ListenTCPAddrPort(netip.MustParseAddrPort(targetAddress))
	if err != nil {
		return err
	}
	defer tunnelListener.Close()
	controlListener, err := net.Listen("tcp4", loopback+":0")
	if err != nil {
		return err
	}
	defer controlListener.Close()

	profile, err := json.Marshal(subscription(bind.port, clientKey, serverKey.PublicKey()))
	if err != nil {
		return err
	}
	if err := writeNewFile(profilePath, profile); err != nil {
		return err
	}
	defer os.Remove(profilePath)
	controlURL := "http://" + controlListener.Addr().String()
	ready := map[string]any{
		"subscription_url": controlURL + "/profile.yaml", "status_url": controlURL + "/status",
		"download_url": "http://" + targetAddress + "/download", "download_bytes": downloadSize,
		"download_sha256": bench.digest, "upload_url": "http://" + targetAddress + "/upload",
		"upload_bytes": uploadSize, "peer_port": bind.port,
	}
	readyPayload, err := json.Marshal(ready)
	if err != nil {
		return err
	}

	tunnelMux := http.NewServeMux()
	tunnelMux.HandleFunc("GET /download", bench.download)
	tunnelMux.HandleFunc("POST /upload", bench.upload)
	controlMux := http.NewServeMux()
	var subscriptionHits atomic.Uint64
	var subscriptionBytes atomic.Uint64
	var subscriptionUA atomic.Value
	controlMux.HandleFunc("GET /profile.yaml", func(w http.ResponseWriter, r *http.Request) {
		subscriptionUA.Store(r.UserAgent())
		subscriptionHits.Add(1)
		w.Header().Set("Content-Type", "application/yaml")
		w.Header().Set("Content-Disposition", `attachment; filename="windows-stock-lab.yaml"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(profile)))
		sent, err := w.Write(profile)
		if err == nil {
			subscriptionBytes.Add(uint64(sent))
		}
	})
	controlMux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		status, err := peer.IpcGet()
		if err != nil {
			http.Error(w, "peer unavailable", http.StatusServiceUnavailable)
			return
		}
		userAgent, _ := subscriptionUA.Load().(string)
		values := map[string]any{
			"download_requests": bench.downloadRequests.Load(), "download_bytes": bench.downloaded.Load(),
			"upload_requests": bench.uploadRequests.Load(), "upload_bytes": bench.uploaded.Load(),
			"upload_declared_bytes": bench.uploadDeclared.Load(), "upload_stream_bytes": bench.uploadStream.Load(),
			"upload_acks":       bench.uploadAcks.Load(),
			"subscription_hits": subscriptionHits.Load(), "subscription_user_agent": userAgent,
			"subscription_bytes":         subscriptionBytes.Load(),
			"udp_rcvbuf_requested_bytes": udpReceiveSize,
			"udp_rcvbuf_effective_bytes": bind.receiveBuffer.Load(),
			"udp_datagrams":              bind.datagrams.Load(),
			"udp_read_bytes":             bind.received.Load(),
			"udp_read_errors":            bind.readErrors.Load(),
		}
		for _, line := range strings.Split(status, "\n") {
			key, value, _ := strings.Cut(line, "=")
			switch key {
			case "last_handshake_time_sec", "rx_bytes", "tx_bytes":
				values[key], _ = strconv.ParseUint(value, 10, 64)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(values)
	})

	finished := make(chan error, 2)
	control := startHTTP(controlListener, controlMux, finished)
	defer control.Close()
	origin := startHTTP(tunnelListener, tunnelMux, finished)
	defer origin.Close()
	if err := writeNewFile(readyPath, readyPayload); err != nil {
		return err
	}
	defer os.Remove(readyPath)
	fmt.Println("WINDOWS_STOCK_ORIGIN_READY=1")
	timer := time.NewTimer(fixtureTimeout)
	defer timer.Stop()
	select {
	case err := <-finished:
		return err
	case <-timer.C:
		return nil
	}
}

func subscription(port uint16, clientKey *ecdh.PrivateKey, serverKey *ecdh.PublicKey) map[string]any {
	return map[string]any{
		"mode": "rule", "allow-lan": false, "bind-address": loopback, "ipv6": false,
		"tun": map[string]any{
			"auto-detect-interface": false, "route-exclude-address": excludeOtherIPv4(),
		},
		// Keep the stock Windows TUN interface's address range separate from
		// the numeric test IP. The fixture uses no DNS or off-host services.
		"dns": map[string]any{
			"enable": true, "enhanced-mode": "redir-host", "fake-ip-range": "198.19.0.1/24", "ipv6": false,
			"nameserver": []string{"udp://127.0.0.1:9"}, "default-nameserver": []string{"udp://127.0.0.1:9"},
		},
		"rules": []string{"IP-CIDR," + targetIP + "/32,Fixture WG,no-resolve", "MATCH,REJECT"},
		"proxies": []map[string]any{{
			"name": "Fixture WG", "type": "wireguard", "server": loopback, "port": port,
			"ip": clientIP, "private-key": base64.StdEncoding.EncodeToString(clientKey.Bytes()),
			"public-key": base64.StdEncoding.EncodeToString(serverKey.Bytes()),
			"udp":        true, "mtu": 1280, "allowed-ips": []string{targetIP + "/32"},
		}},
	}
}

// FlClash enables automatic routing and overwrites route-address. At each
// prefix length, exclude the sibling of the prefix containing the test IP.
func excludeOtherIPv4() []string {
	targetBytes := netip.MustParseAddr(targetIP).As4()
	target := binary.BigEndian.Uint32(targetBytes[:])
	exclusions := make([]string, 0, 32)
	for bits := 1; bits <= 32; bits++ {
		var address [4]byte
		binary.BigEndian.PutUint32(address[:], target^(uint32(1)<<(32-bits)))
		prefix := netip.PrefixFrom(netip.AddrFrom4(address), bits).Masked()
		exclusions = append(exclusions, prefix.String())
	}
	return exclusions
}

type benchmark struct {
	payload          []byte
	digest           string
	downloadRequests atomic.Uint64
	uploadRequests   atomic.Uint64
	downloaded       atomic.Uint64
	uploaded         atomic.Uint64
	uploadDeclared   atomic.Int64
	uploadStream     byteCounter
	uploadAcks       atomic.Uint64
}

type byteCounter struct{ atomic.Uint64 }

func (c *byteCounter) Write(data []byte) (int, error) {
	c.Add(uint64(len(data)))
	return len(data), nil
}

func (b *benchmark) download(w http.ResponseWriter, r *http.Request) {
	if !verifyClient(w, r, &b.downloadRequests) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(downloadSize))
	w.Header().Set("X-Content-SHA256", b.digest)
	w.Header().Set("Cache-Control", "no-store")
	if n, err := w.Write(b.payload); err == nil && n == downloadSize {
		b.downloaded.Add(uint64(n))
	}
}

func (b *benchmark) upload(w http.ResponseWriter, r *http.Request) {
	if !verifyClient(w, r, &b.uploadRequests) {
		return
	}
	b.uploadDeclared.Store(r.ContentLength)
	if r.ContentLength != uploadSize {
		http.Error(w, "exact upload size required", http.StatusBadRequest)
		return
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(hash, &b.uploadStream), http.MaxBytesReader(w, r.Body, uploadSize))
	if err != nil || n != uploadSize {
		http.Error(w, "incomplete upload", http.StatusBadRequest)
		return
	}
	b.uploaded.Add(uint64(n))
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"bytes": n, "sha256": hex.EncodeToString(hash.Sum(nil)), "source": clientIP,
	}); err == nil {
		b.uploadAcks.Add(1)
	}
}

func verifyClient(w http.ResponseWriter, r *http.Request, requests *atomic.Uint64) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host != clientIP {
		http.Error(w, "unexpected tunnel source", http.StatusForbidden)
		return false
	}
	if requests.Add(1) > maxRequests {
		http.Error(w, "request limit reached", http.StatusTooManyRequests)
		return false
	}
	return true
}

func startHTTP(listener net.Listener, mux *http.ServeMux, finished chan<- error) *http.Server {
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 25 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: 8 * time.Second, MaxHeaderBytes: 8192,
	}
	go func() { finished <- server.Serve(listener) }()
	return server
}

func writeNewFile(path string, payload []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(payload)
	return errors.Join(writeErr, file.Close())
}
