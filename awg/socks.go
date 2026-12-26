package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// tunnelNet is the network inside the tunnel (netstack.Net, or a fake in tests).
type tunnelNet interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket(laddr netip.AddrPort) (net.PacketConn, error)
	LookupContextHost(ctx context.Context, host string) ([]string, error)
}

// socksServer accepts only the proxy core: loopback, with a password made for each run.
type socksServer struct {
	net        tunnelNet
	v4, v6     netip.Addr // own addresses in the tunnel, invalid when the tunnel has none of that family
	user, pass string
	names      nameCache
	ready      func() bool // false: the tunnel has no handshake, refuse at once so that a balancer moves on
}

// Every UDP session has two buffers of this size. Larger datagrams do not occur in practice.
const maxDatagram = 9000

const (
	replyFail        = 1
	replyUnreachable = 4
	replyCommand     = 7
)

var bufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// How long one direction may stay silent after the other one has ended
const halfOpen = 2 * time.Minute

// pipe copies until src ends. When half is set, src gets a deadline that moves with every read.
func pipe(dst io.Writer, src io.Reader, conn net.Conn, half *atomic.Bool) {
	b := bufs.Get().(*[]byte)
	defer bufs.Put(b)
	for {
		n, err := src.Read(*b)
		if n > 0 {
			if _, werr := dst.Write((*b)[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
		if half.Load() {
			conn.SetReadDeadline(time.Now().Add(halfOpen))
		}
	}
}

func (s *socksServer) serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(50 * time.Millisecond) // out of files: wait instead of spinning
			continue
		}
		go func() {
			defer c.Close()
			s.handle(c)
		}()
	}
}

// readAddr returns either an address or a name.
func readAddr(r io.Reader) (ip netip.Addr, host string, port uint16, err error) {
	var b [257]byte
	if _, err = io.ReadFull(r, b[:1]); err != nil {
		return
	}
	n := 0
	name := false
	switch b[0] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		if _, err = io.ReadFull(r, b[:1]); err != nil {
			return
		}
		n, name = int(b[0]), true
	}
	if n == 0 {
		return ip, "", 0, errors.New("bad address")
	}
	if _, err = io.ReadFull(r, b[:n+2]); err != nil {
		return
	}
	port = binary.BigEndian.Uint16(b[n:])
	if name {
		return ip, string(b[:n]), port, nil
	}
	ip, _ = netip.AddrFromSlice(b[:n])
	return ip.Unmap(), "", port, nil
}

func (s *socksServer) auth(r *bufio.Reader, c net.Conn) bool {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || h[0] != 5 {
		return false
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(r, methods); err != nil {
		return false
	}
	ok := false
	for _, m := range methods {
		ok = ok || m == 2
	}
	if !ok {
		c.Write([]byte{5, 0xff})
		return false
	}
	c.Write([]byte{5, 2})
	field := func() []byte {
		n, err := r.ReadByte()
		if err != nil {
			return nil
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil
		}
		return b
	}
	if v, err := r.ReadByte(); err != nil || v != 1 {
		return false
	}
	user, pass := field(), field()
	if subtle.ConstantTimeCompare(user, []byte(s.user))&subtle.ConstantTimeCompare(pass, []byte(s.pass)) != 1 {
		c.Write([]byte{1, 1})
		return false
	}
	c.Write([]byte{1, 0})
	return true
}

func (s *socksServer) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReaderSize(c, 4096)
	if !s.auth(r, c) {
		return
	}
	var q [3]byte
	if _, err := io.ReadFull(r, q[:]); err != nil || q[0] != 5 {
		return
	}
	ip, host, port, err := readAddr(r)
	if err != nil {
		return
	}
	if host == "" {
		host = ip.String()
	}
	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if !s.ready() {
		reply(replyUnreachable)
		return
	}
	switch q[1] {
	case 1:
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		up, err := s.dial(ctx, host, strconv.Itoa(int(port)))
		cancel()
		if err != nil {
			reply(replyUnreachable)
			return
		}
		defer up.Close()
		reply(0)
		c.SetDeadline(time.Time{})
		var half atomic.Bool
		done := make(chan struct{})
		end := func(dst, other net.Conn) {
			if w, ok := dst.(interface{ CloseWrite() error }); ok {
				w.CloseWrite()
			}
			half.Store(true)
			other.SetReadDeadline(time.Now().Add(halfOpen))
		}
		go func() {
			pipe(up, r, c, &half)
			end(up, up)
			close(done)
		}()
		pipe(c, up, up, &half)
		end(c, c)
		<-done
	case 3:
		s.associate(c, r, reply)
	default:
		reply(replyCommand)
	}
}

// associate relays UDP while the control connection is open. One source port for all destinations, so
// games and calls that depend on it (full cone NAT) work as far as the exit allows it.
func (s *socksServer) associate(c net.Conn, r io.Reader, reply func(byte)) {
	in, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		reply(replyFail)
		return
	}
	defer in.Close()
	port := in.LocalAddr().(*net.UDPAddr).Port
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	c.SetDeadline(time.Time{})

	var mu sync.Mutex
	var client netip.AddrPort
	outs := map[bool]net.PacketConn{}
	closed := false
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		closed = true
		for _, o := range outs {
			o.Close()
		}
	}()
	back := func(o net.PacketConn) {
		b := make([]byte, maxDatagram+22)
		for {
			n, from, err := o.ReadFrom(b[22:])
			if err != nil {
				return
			}
			if n == maxDatagram {
				continue // may be cut
			}
			ap := from.(*net.UDPAddr).AddrPort()
			ip := ap.Addr().Unmap()
			h := 22 - 6 - ip.BitLen()/8
			b[h], b[h+1], b[h+2], b[h+3] = 0, 0, 0, 1
			if ip.Is6() {
				b[h+3] = 4
			}
			copy(b[h+4:], ip.AsSlice())
			binary.BigEndian.PutUint16(b[20:], ap.Port())
			mu.Lock()
			to := client
			mu.Unlock()
			in.WriteToUDPAddrPort(b[h:22+n], to)
		}
	}
	out := func(v6 bool) net.PacketConn {
		mu.Lock()
		defer mu.Unlock()
		if o := outs[v6]; o != nil || closed {
			return o
		}
		// The own address: the stack refuses to bind to 0.0.0.0
		ip := s.v4
		if v6 {
			ip = s.v6
		}
		if !ip.IsValid() {
			return nil
		}
		o, err := s.net.ListenPacket(netip.AddrPortFrom(ip, 0))
		if err != nil {
			return nil
		}
		outs[v6] = o
		go back(o)
		return o
	}
	go func() {
		b := make([]byte, maxDatagram+300)
		for {
			n, from, err := in.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			mu.Lock()
			if !client.IsValid() {
				client = from
			}
			ok := from == client
			mu.Unlock()
			if !ok || n < 4 || n == len(b) || b[2] != 0 { // another sender, or a fragment
				continue
			}
			rd := &sliceReader{b: b[3:n]}
			ip, host, port, err := readAddr(rd)
			if err != nil {
				continue
			}
			if !ip.IsValid() { // a name, or an address written as text
				ip, err = netip.ParseAddr(host)
			}
			if err != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				ips := s.lookup(ctx, host)
				cancel()
				if len(ips) == 0 {
					continue
				}
				ip = ips[0]
			}
			if o := out(ip.Is6()); o != nil {
				o.WriteTo(rd.b, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)))
			}
		}
	}()
	io.Copy(io.Discard, r) // until the core closes the association
}

// nameCache keeps the names resolved inside the tunnel for a short time. The core sends names when FakeDNS is
// used, and without it every connection would wait for one more round trip.
type nameCache struct {
	mu sync.Mutex
	m  map[string]cachedName
}

type cachedName struct {
	ips   []netip.Addr
	until time.Time
}

func (s *socksServer) lookup(ctx context.Context, host string) []netip.Addr {
	c := &s.names
	now := time.Now()
	c.mu.Lock()
	e, ok := c.m[host]
	c.mu.Unlock()
	if ok && now.Before(e.until) {
		return e.ips
	}
	found, err := s.net.LookupContextHost(ctx, host)
	e = cachedName{until: now.Add(time.Minute)}
	if err != nil {
		e.until = now.Add(3 * time.Second)
	}
	for _, a := range found {
		if ip, err := netip.ParseAddr(a); err == nil && (ip.Is4() && s.v4.IsValid() || ip.Is6() && s.v6.IsValid()) {
			e.ips = append(e.ips, ip)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) >= 1024 {
		c.m = map[string]cachedName{}
	}
	c.m[host] = e
	return e.ips
}

func (s *socksServer) dial(ctx context.Context, host, port string) (net.Conn, error) {
	if _, err := netip.ParseAddr(host); err == nil {
		return s.net.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	err := errors.New("name not found")
	ips := s.lookup(ctx, host)
	for i, ip := range ips[:min(len(ips), 3)] {
		var c net.Conn
		one, cancel := context.WithTimeout(ctx, 5*time.Second)
		if i == len(ips)-1 {
			cancel()
			one, cancel = context.WithCancel(ctx)
		}
		c, err = s.net.DialContext(one, "tcp", net.JoinHostPort(ip.String(), port))
		cancel()
		if err == nil {
			return c, nil
		}
	}
	return nil, err
}

type sliceReader struct{ b []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}
