package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
)

const (
	policyTimeout     = 500 * time.Millisecond
	policyInterval    = time.Second
	maxPending        = 16 << 20
	maxSessions       = 32
	maxPolicyResponse = 1024
)

type authRequest struct {
	Op       string `json:"op"`
	Password string `json:"password"`
}

type usageRequest struct {
	Op string `json:"op"`
	ID string `json:"id"`
	RX uint64 `json:"rx"`
	TX uint64 `json:"tx"`
}

type policyResponse struct {
	OK bool   `json:"ok"`
	ID string `json:"id"`
}

type policyCall func(request any) (policyResponse, error)

type unixPolicy struct{ path string }

func (u unixPolicy) call(request any) (policyResponse, error) {
	var response policyResponse
	deadline := time.Now().Add(policyTimeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("unix", u.path)
	if err != nil {
		return response, err
	}
	defer conn.Close()
	if err := requireRootPeer(conn.(*net.UnixConn)); err != nil {
		return response, err
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return response, err
	}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return response, err
	}
	data, err := bufio.NewReaderSize(conn, maxPolicyResponse).ReadSlice('\n')
	if err != nil {
		return response, err
	}
	err = json.Unmarshal(data, &response)
	return response, err
}

func requireRootPeer(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return sockErr
	}
	if cred.Uid != 0 {
		return errors.New("untrusted relay policy peer")
	}
	return nil
}

type relayPolicy struct {
	call     policyCall
	permits  chan struct{}
	mu       sync.Mutex
	sessions map[string]*relaySession
	streams  sync.Map
	work     sync.WaitGroup
	stopping bool
}

type relaySession struct {
	mu         sync.Mutex
	id         string
	rx, tx     uint64
	pending    uint64
	last       time.Time
	denied     bool
	disconnect func()
	done       chan struct{}
	streams    map[server.HyStream]struct{}
}

func newRelayPolicy(call policyCall) *relayPolicy {
	return &relayPolicy{
		call: call, permits: make(chan struct{}, maxSessions), sessions: make(map[string]*relaySession),
	}
}

func (p *relayPolicy) Authenticate(_ net.Addr, password string, _ uint64) (bool, string) {
	// An issued credential is small. Bound work for unauthenticated requests.
	if len(password) == 0 || len(password) > 1024 {
		return false, ""
	}
	p.mu.Lock()
	if p.stopping || !take(p.permits) {
		p.mu.Unlock()
		return false, ""
	}
	p.work.Add(1)
	p.mu.Unlock()
	attached := false
	defer func() {
		if !attached {
			<-p.permits
			p.work.Done()
		}
	}()
	response, err := p.call(authRequest{Op: "auth", Password: password})
	id := response.ID
	_, hexErr := hex.DecodeString(id)
	if err != nil || !response.OK || len(id) != 32 || hexErr != nil || strings.ToLower(id) != id {
		return false, ""
	}
	s := &relaySession{id: id, last: time.Now(), done: make(chan struct{}), streams: make(map[server.HyStream]struct{})}
	p.mu.Lock()
	if p.sessions[id] != nil {
		p.mu.Unlock()
		return false, ""
	}
	if p.stopping {
		p.mu.Unlock()
		p.flushClose(s)
		return false, ""
	}
	p.sessions[id] = s
	attached = true
	p.mu.Unlock()
	go p.watch(s)
	return true, id
}

func (p *relayPolicy) session(id string) *relaySession {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[id]
}

// check is called with the session lock held. The broker sees monotonic totals,
// including acknowledged usage, so an uncertain response can be retried on close.
func (p *relayPolicy) check(s *relaySession) bool {
	response, err := p.call(usageRequest{Op: "check", ID: s.id, RX: s.rx, TX: s.tx})
	if err != nil || !response.OK {
		return false
	}
	s.pending = 0
	s.last = time.Now()
	return true
}

func (p *relayPolicy) watch(s *relaySession) {
	timer := time.NewTimer(policyInterval)
	defer timer.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-timer.C:
			s.mu.Lock()
			remaining := time.Until(s.last.Add(policyInterval))
			if !s.denied && remaining > 0 {
				s.mu.Unlock()
				timer.Reset(remaining)
				continue
			}
			allowed := !s.denied && p.check(s)
			if !allowed {
				p.deny(s)
			}
			s.mu.Unlock()
			if !allowed {
				// Withhold future traffic immediately even if the peer keeps its QUIC
				// connection idle after its last usable stream is closed.
				p.finish(s.id)
				return
			}
			timer.Reset(policyInterval)
		}
	}
}

// Hysteria's TX is client upload to the origin. The policy ledger records it as RX.
func (p *relayPolicy) LogTraffic(id string, upload, download uint64) bool {
	s := p.session(id)
	if s == nil || upload > maxPending || download > maxPending || upload+download > maxPending {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.denied {
		return false
	}
	if (s.pending+upload+download > maxPending || time.Since(s.last) >= policyInterval) && !p.check(s) {
		p.deny(s)
		return false
	}
	s.rx += upload
	s.tx += download
	s.pending += upload + download
	return true
}

func (p *relayPolicy) deny(s *relaySession) {
	s.denied = true
	for stream := range s.streams {
		p.streams.Delete(stream)
		_ = stream.SetDeadline(time.Now())
		_ = stream.Close()
	}
	clear(s.streams)
}

func (p *relayPolicy) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	if s := p.session(stats.AuthID); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.denied {
			s.streams[stream] = struct{}{}
			p.streams.Store(stream, s)
			return
		}
	}
	_ = stream.SetDeadline(time.Now())
	_ = stream.Close()
}

func (p *relayPolicy) UntraceStream(stream server.HyStream) {
	if value, ok := p.streams.LoadAndDelete(stream); ok {
		s := value.(*relaySession)
		s.mu.Lock()
		delete(s.streams, stream)
		s.mu.Unlock()
	}
}

// OnSessionDenied is registered by the pinned HY2 server at authentication.
// Closing only the TCP streams leaves a keepalive connection offering a stale
// session ID forever. A fresh connection must pass ordinary authentication.
func (p *relayPolicy) OnSessionDenied(id string, disconnect func()) {
	if s := p.session(id); s != nil {
		s.mu.Lock()
		if !s.denied {
			s.disconnect = disconnect
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
	}
	// Revocation raced registration. Never wait on QUIC under a policy lock.
	go disconnect()
}

func (p *relayPolicy) LogOnlineState(id string, online bool) {
	if !online {
		p.finish(id)
	}
}

func (p *relayPolicy) flushClose(s *relaySession) {
	request := usageRequest{Op: "close", ID: s.id, RX: s.rx, TX: s.tx}
	for range 3 {
		if _, err := p.call(request); err == nil {
			return
		}
	}
}

func (p *relayPolicy) finish(id string) {
	p.mu.Lock()
	s := p.sessions[id]
	delete(p.sessions, id)
	p.mu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	denied, disconnect := s.denied, s.disconnect
	p.deny(s)
	close(s.done)
	s.mu.Unlock()
	if denied && disconnect != nil {
		// Closing the transport can re-enter LogOnlineState(false). Do not
		// delay the final usage report or hold either mutex while closing it.
		go disconnect()
	}
	p.flushClose(s)
	<-p.permits
	p.work.Done()
}

func (p *relayPolicy) shutdown() {
	p.mu.Lock()
	p.stopping = true
	ids := make([]string, 0, len(p.sessions))
	for id := range p.sessions {
		ids = append(ids, id)
	}
	p.mu.Unlock()
	for _, id := range ids {
		go p.finish(id)
	}
	p.work.Wait()
}

var _ server.Authenticator = (*relayPolicy)(nil)
var _ server.TrafficLogger = (*relayPolicy)(nil)
