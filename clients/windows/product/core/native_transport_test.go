// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

type deniedNativeWrite struct{ net.Conn }

func (c deniedNativeWrite) Write([]byte) (int, error) { return 0, errors.New("SYNTHETIC_SEND_DENIED") }

type mtuBoundNativeWrite struct{ net.Conn }

func (c mtuBoundNativeWrite) Write(b []byte) (int, error) {
	if len(b) > 1232 {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.Errno(10040)}
	}
	return c.Conn.Write(b)
}

func TestNativeUDPRebindKeepsExistingWireGuardSessionData(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	socket, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	c := newNativeConn([]net.Conn{mtuBoundNativeWrite{socket}}, []uint16{8443})
	defer c.Close()
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, peer, err := server.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			server.WriteToUDP(buffer[:n], peer)
		}
	}()
	// ClientBind may reconnect its UDP socket while WG retains authenticated
	// session keys. Its next send is encrypted data, not a fresh initiation.
	packet := append([]byte{4, 0, 0, 0}, bytes.Repeat([]byte{17}, 1228)...)
	c.SetReadDeadline(time.Now().Add(time.Second))
	for i := 0; i < 20; i++ {
		if _, err := c.Write(packet); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 4096)
		n, err := c.Read(buffer)
		if err != nil || !bytes.Equal(buffer[:n], packet) {
			t.Fatalf("resumed WG data lost: %v", err)
		}
	}
	oversize := append([]byte{4, 0, 0, 0}, make([]byte, 1404)...)
	if _, err := c.Write(oversize); nativeError(err) != 10040 {
		t.Fatal("oversized write error not preserved", err)
	}
	if c.events["NATIVE_UDP_8443_WRITE_ERROR_10040"] != 1 {
		t.Fatal("winning socket error was not counted")
	}
	if _, err := c.Write(append([]byte{1, 0, 0, 0}, make([]byte, 144)...)); err != nil {
		t.Fatal(err)
	}
	if c.attempt != -1 {
		t.Fatal("transport manufactured a new WireGuard handshake")
	}
}

func TestNativeUDPPrimaryAndBlockedPrimarySecondary(t *testing.T) {
	for _, ports := range [][]uint16{{51820, 443}, {443, 8443}, {8443, 443}, {51820, 8443, 443}} {
		t.Run(fmt.Sprintf("ports_%v", ports), func(t *testing.T) {
			testNativePortFailover(t, ports)
		})
	}
}

func testNativePortFailover(t *testing.T, ports []uint16) {
	for _, loss := range []int{0, 1, 2, 3, 4} {
		t.Run([]string{"primary", "primary_request_lost", "primary_reply_lost_shared_replay_guard", "late_obsolete_primary_reply", "synchronous_primary_send_denied"}[loss], func(t *testing.T) {
			var replay sync.Mutex
			seen := make(map[string]int)
			replayedAcrossPorts := false
			var sockets []net.Conn
			var servers []*net.UDPConn
			for i := range ports {
				s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if e != nil {
					t.Fatal(e)
				}
				servers = append(servers, s)
				c, e := net.DialUDP("udp4", nil, s.LocalAddr().(*net.UDPAddr))
				if e != nil {
					t.Fatal(e)
				}
				if i < len(ports)-1 && loss == 4 {
					sockets = append(sockets, deniedNativeWrite{c})
				} else {
					sockets = append(sockets, c)
				}
				go func(i int, s *net.UDPConn) {
					b := make([]byte, 4096)
					for {
						n, a, e := s.ReadFromUDP(b)
						if e != nil {
							return
						}
						if i < len(ports)-1 && loss == 1 {
							continue
						}
						// Both aliases reach ONE WG peer. A lost response does
						// not permit an already accepted initiation to be replayed.
						replay.Lock()
						previous, duplicate := seen[string(b[:n])]
						replayedAcrossPorts = replayedAcrossPorts || (duplicate && previous != i)
						seen[string(b[:n])] = i
						replay.Unlock()
						if duplicate || (i < len(ports)-1 && loss == 2) {
							continue
						}
						response := make([]byte, 92)
						response[0] = 2
						if loss == 3 {
							delay := 100 * time.Millisecond
							if i == 0 {
								delay = 250 * time.Millisecond
							}
							go func() { time.Sleep(delay); s.WriteToUDP(response, a) }()
						} else {
							s.WriteToUDP(response, a)
						}
					}
				}(i, s)
			}
			defer func() {
				for _, s := range servers {
					s.Close()
				}
			}()
			c := newNativeConn(sockets, ports)
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(time.Second))
			packet := append([]byte{1, 0, 0, 0}, make([]byte, 144)...)
			start := time.Now()
			if _, e := c.Write(packet); e != nil {
				t.Fatal(e)
			}
			if loss > 0 && loss < 4 {
				// Model a fresh retry from WG, without changing its real
				// five-second retry timer in the product.
				go func() {
					time.Sleep(50 * time.Millisecond)
					c.Write(packet) // byte-identical retransmit cannot race ports
					time.Sleep(150 * time.Millisecond)
					for i := 1; i < len(ports); i++ {
						retry := append([]byte(nil), packet...)
						retry[4] = byte(i)
						c.Write(retry)
						if loss == 3 {
							return // only the obsolete first reply is delayed past the retry
						}
						time.Sleep(50 * time.Millisecond)
					}
				}()
			}
			b := make([]byte, 4096)
			n, e := c.Read(b)
			if e != nil || n != 92 || b[0] != 2 {
				t.Fatal("no handshake response", e)
			}
			want := 0
			if loss == 3 {
				want = 1
			} else if loss > 0 {
				want = len(ports) - 1
			}
			if c.winner != want || time.Since(start) > time.Second {
				t.Fatal("wrong native port", c.winner)
			}
			replay.Lock()
			replayed := replayedAcrossPorts
			replay.Unlock()
			if replayed {
				t.Fatal("a sent initiation was replayed across ports")
			}
			if !bytes.Equal(packet[:4], []byte{1, 0, 0, 0}) {
				t.Fatal("WireGuard bytes modified")
			}
		})
	}
}

type blockedNativeWrite struct {
	net.Conn
	started chan struct{}
	finish  chan struct{}
}

func (c blockedNativeWrite) Write(frame []byte) (int, error) {
	close(c.started)
	<-c.finish
	return len(frame), nil
}

func TestEstablishedNativeReadCanProgressDuringBlockedSend(t *testing.T) {
	socket := blockedNativeWrite{started: make(chan struct{}), finish: make(chan struct{})}
	conn := &nativeConn{
		sockets: []net.Conn{socket}, ports: []uint16{443}, winner: 0,
		done: make(chan struct{}), readChanged: make(chan struct{}),
		incoming: make(chan nativeRead, 1), free: make(chan *[4096]byte, 1),
	}
	packet := new([4096]byte)
	packet[0] = 4
	writeDone := make(chan error, 1)
	go func() { _, err := conn.Write(packet[:32]); writeDone <- err }()
	defer func() {
		close(socket.finish)
		if err := <-writeDone; err != nil {
			t.Error(err)
		}
	}()
	<-socket.started

	conn.incoming <- nativeRead{data: packet, size: 32, index: 0}
	readDone := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 32)); readDone <- err }()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("established send blocked independently available receive")
	}
}
