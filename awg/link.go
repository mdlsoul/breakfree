package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// WARP does not answer the same key for about half a minute after a disconnect. Less patience than that
	// would take a good port for a blocked one.
	patience = 45 * time.Second
	// A key that never worked here has nothing to wait for
	firstPatience = 12 * time.Second
	// A working tunnel renews its keys every two minutes
	lost = 200 * time.Second
	// Pause after all variants were tried without an answer. The device itself gives up after 90 s, so with a
	// single variant the pause must be shorter than that to go on trying all the time.
	rest = 2 * time.Minute
	// A connection that lived this long has renewed its keys: the variant works. Before that a provider may
	// still cut it off.
	proven     = 150 * time.Second
	restSingle = 40 * time.Second // with patience still less than the 90 s
	resolveTTL = 5 * time.Minute
)

// tunnelDevice is the part of device.Device that link needs.
type tunnelDevice interface {
	IpcSet(string) error
	IpcGet() (string, error)
	Up() error
	Down() error
}

type variant struct {
	Mask string `json:"mask"`
	Port int    `json:"port"`

	params string
}

// link keeps the tunnel connected: resolves the endpoint, watches the handshake, and when there is no
// answer tries the next variant. A variant that works is kept until it is really lost.
type link struct {
	c        *runConfig
	dev      tunnelDevice
	variants []variant
	now      func() time.Time
	resolve  func(ctx context.Context, host string) ([]netip.Addr, error)

	reachable func(netip.Addr) bool // is there a route
	kick      chan struct{}         // the WAN came back: connect now, starting with what worked
	cur       int
	good      int          // the variant that worked last, -1 if none did
	tried     map[int]bool // variants already attempted in the current round
	since     time.Time
	resting   time.Time
	handshake time.Time
	addrs     []netip.Addr
	addr      int
	resolved  time.Time
	started   bool
	connected atomic.Bool
	// Some providers let the handshake through and drop everything after it. With several variants a
	// connection counts only when data passes. A single-variant config has nothing to choose from.
	probe    func(context.Context) bool
	probed   chan bool       // result of a running check, nil if none runs
	verified time.Time       // since when data passes, zero: it does not yet
	cut      map[string]bool // masks that connected and were cut off soon after
	seen     bool            // this key had a connection, so the server may be silent for a while
	misses   int
	rx, tx   uint64 // counters of the device
	txAtRx   uint64
	rxTime   time.Time
	last     string
}

func hexKey(v string) string {
	b, _ := base64.StdEncoding.DecodeString(v)
	return hex.EncodeToString(b)
}

func newLink(c *runConfig, dev tunnelDevice) *link {
	l := &link{c: c, dev: dev, now: time.Now, kick: make(chan struct{}, 1), good: -1, tried: map[int]bool{}, cut: map[string]bool{}}
	masks, ports := c.Masks, c.Ports
	if len(masks) == 0 {
		masks = []mask{{"config", c.Params}}
	}
	if len(ports) == 0 {
		ports = []int{c.Port}
	}
	// Try the preferred mask across all ports before moving to the next mask: a blocked port fails every
	// mask, while a mask that gets cut off after the handshake is skipped across the remaining ports via l.cut.
	for _, m := range masks {
		for _, p := range ports {
			l.variants = append(l.variants, variant{m.Name, p, m.Params})
		}
	}
	var saved variant
	if b, err := os.ReadFile(c.Choice); c.Choice != "" && err == nil && json.Unmarshal(b, &saved) == nil {
		for i, v := range l.variants {
			if v.Mask == saved.Mask && v.Port == saved.Port {
				l.cur, l.good, l.seen = i, i, true
			}
		}
	}
	l.reachable = func(ip netip.Addr) bool {
		c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 53))) // sends nothing
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, c.Resolver)
	}}
	l.resolve = func(ctx context.Context, host string) ([]netip.Addr, error) { return r.LookupNetIP(ctx, "ip", host) }
	return l
}

func (l *link) up() bool { return l.connected.Load() }

// uapi describes the whole tunnel for one variant.
func (l *link) uapi(v variant, ip netip.Addr) (string, error) {
	m, err := parseParams(v.params)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nfwmark=%d\n", hexKey(l.c.PrivateKey), l.c.Mark)
	for _, p := range params {
		val := m[p.name]
		if p.kind == secret && val != "" {
			val = hexKey(val)
		}
		if val == "" {
			val = p.unset() // the device keeps what the variant before set
		}
		fmt.Fprintf(&b, "%s=%s\n", p.uapi, val)
	}
	fmt.Fprintf(&b, "replace_peers=true\npublic_key=%s\n", hexKey(l.c.PublicKey))
	if l.c.PresharedKey != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", hexKey(l.c.PresharedKey))
	}
	fmt.Fprintf(&b, "endpoint=%s\nreplace_allowed_ips=true\n", netip.AddrPortFrom(ip, uint16(v.Port)))
	for _, a := range l.c.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	ka := l.c.Keepalive
	if ka == "" || ka == "0" {
		ka = "25" // the handshake is how link sees that the tunnel works
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", ka)
	return b.String(), nil
}

func (l *link) lookup(ctx context.Context) {
	if ip, err := netip.ParseAddr(l.c.Host); err == nil {
		l.addrs = []netip.Addr{ip}
		return
	}
	if l.now().Sub(l.resolved) < resolveTTL && len(l.addrs) > 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	found, err := l.resolve(ctx, l.c.Host)
	if err != nil {
		return // keep the addresses that are already known
	}
	var v4, v6 []netip.Addr
	for _, ip := range found {
		ip = ip.Unmap()
		switch {
		case ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || !l.reachable(ip):
		case ip.Is4():
			v4 = append(v4, ip)
		default:
			v6 = append(v6, ip)
		}
	}
	if good := append(v4, v6...); len(good) > 0 {
		l.addrs, l.resolved = good, l.now()
	}
}

// connect starts over with the current variant.
func (l *link) connect() error {
	v := l.variants[l.cur]
	set, err := l.uapi(v, l.addrs[l.addr%len(l.addrs)])
	if err != nil {
		return err
	}
	if l.started {
		l.dev.Down()
	}
	if err := l.dev.IpcSet(set); err != nil {
		return fmt.Errorf("the settings were refused")
	}
	if err := l.dev.Up(); err != nil {
		return err
	}
	l.started, l.since, l.handshake = true, l.now(), time.Time{}
	l.probed, l.verified, l.misses = nil, time.Time{}, 0
	l.rx, l.txAtRx, l.rxTime = 0, 0, l.now()
	return nil
}

func (l *link) readHandshake() {
	s, err := l.dev.IpcGet()
	if err != nil {
		return
	}
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(nil, 1<<20)
	rx := l.rx
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "last_handshake_time_sec="); ok {
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				l.handshake, l.seen = time.Unix(n, 0), true
			}
		} else if v, ok := strings.CutPrefix(sc.Text(), "rx_bytes="); ok {
			rx, _ = strconv.ParseUint(v, 10, 64)
		} else if v, ok := strings.CutPrefix(sc.Text(), "tx_bytes="); ok {
			l.tx, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	if rx != l.rx {
		l.rx, l.txAtRx, l.rxTime = rx, l.tx, l.now()
	}
}

// passes tells whether data goes through: 1 yes, 0 not known yet, -1 no.
func (l *link) passes(ctx context.Context) int {
	if l.probe == nil || len(l.variants) < 2 {
		return 1
	}
	if l.probed != nil {
		select {
		case ok := <-l.probed:
			l.probed = nil
			if ok {
				if l.misses = 0; l.verified.IsZero() {
					l.verified = l.now()
				}
				l.txAtRx, l.rxTime = l.tx, l.now()
			} else if l.misses++; l.misses >= 2 {
				return -1
			}
		default:
		}
	}
	// Later checks run only when there are requests without answers
	silent := l.tx-l.txAtRx > 1000 && l.now().Sub(l.rxTime) > 15*time.Second
	if l.probed == nil && (l.verified.IsZero() || silent) {
		done := make(chan bool, 1)
		l.probed = done
		go func() {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			done <- l.probe(ctx)
		}()
	}
	if !l.verified.IsZero() {
		return 1
	}
	return 0
}

// next goes on to another variant, postponing cut masks until uncut ones are tried, or rests after all.
func (l *link) next() error {
	n := len(l.variants)
	l.tried[l.cur] = true
	if len(l.tried) >= n {
		clear(l.cut)
		// The device goes on trying the last variant during the pause
		l.resting = l.now().Add(rest)
		if len(l.variants) == 1 {
			l.resting = l.now().Add(restSingle)
		}
		l.report("no_answer", "")
		return nil
	}
	pick := -1
	for k := 1; k < n; k++ {
		idx := (l.cur + k) % n
		if !l.tried[idx] && !l.cut[l.variants[idx].Mask] {
			pick = idx
			break
		}
	}
	if pick < 0 { // only postponed (cut) masks are left: try them before resting
		clear(l.cut)
		for k := 1; k < n; k++ {
			idx := (l.cur + k) % n
			if !l.tried[idx] {
				pick = idx
				break
			}
		}
	}
	l.cur = pick
	return l.connect()
}

func (l *link) step(ctx context.Context) error {
	now := l.now()
	if !l.started {
		if l.lookup(ctx); len(l.addrs) == 0 {
			l.report("resolving", "")
			return nil
		}
		if err := l.connect(); err != nil {
			l.report("error", err.Error())
			return err
		}
	}
	l.readHandshake()
	if !l.resting.IsZero() && l.misses >= 2 {
		if now.Before(l.resting) {
			l.report("no_answer", "")
			return nil
		}
		return l.restart(ctx, l.addr+1)
	}
	if !l.handshake.IsZero() && now.Sub(l.handshake) < lost {
		switch l.passes(ctx) {
		case 0:
			l.report("checking", "")
			return nil
		case -1:
			l.connected.Store(false)
			if !l.verified.IsZero() && now.Sub(l.verified) > proven {
				return l.connect() // it did work, so the network may have been away for a moment
			}
			l.cut[l.variants[l.cur].Mask] = true
			if l.good == l.cur {
				l.good = -1
			}
			return l.next()
		}
		if !l.connected.Swap(true) && l.verified.IsZero() {
			l.verified = now
		}
		if l.good != l.cur && now.Sub(l.verified) > proven {
			l.good = l.cur
			clear(l.cut)
			l.save()
		}
		clear(l.tried)
		l.resting = time.Time{}
		l.report("connected", "")
		return nil
	}
	if l.connected.Swap(false) {
		l.since = now // it worked until now: give the same variant its full time again
	}
	if !l.resting.IsZero() {
		if now.Before(l.resting) {
			l.report("no_answer", "")
			return nil
		}
		return l.restart(ctx, l.addr+1)
	}
	wait := patience
	if !l.seen {
		wait = firstPatience
	}
	if now.Sub(l.since) < wait {
		l.report("connecting", "")
		return nil
	}
	l.lookup(ctx)
	return l.next()
}

// restart begins a new round with the variant that worked last.
func (l *link) restart(ctx context.Context, addr int) error {
	l.resting = time.Time{}
	clear(l.tried)
	l.connected.Store(false)
	l.addr = addr // one address for all variants of a round, the next one for the next round
	if l.good >= 0 {
		l.cur = l.good
	}
	if l.lookup(ctx); len(l.addrs) == 0 {
		return nil // the first step is still waiting for the address
	}
	return l.connect()
}

func (l *link) save() {
	if l.c.Choice == "" {
		return
	}
	b, _ := json.Marshal(l.variants[l.cur])
	if old, err := os.ReadFile(l.c.Choice); err == nil && string(old) == string(b) {
		return
	}
	writeFile(l.c.Choice, b)
}

func writeFile(path string, b []byte) {
	tmp := path + ".tmp"
	os.MkdirAll(filepath.Dir(path), 0o700)
	if os.WriteFile(tmp, b, 0o600) != nil || os.Rename(tmp, path) != nil {
		os.Remove(tmp)
	}
}

func (l *link) report(state, msg string) {
	v := l.variants[l.cur]
	st := map[string]any{"state": state, "mask": v.Mask, "port": v.Port, "attempt": min(len(l.tried)+1, len(l.variants)), "attempts": len(l.variants)}
	if msg != "" {
		st["error"] = msg
	}
	if !l.handshake.IsZero() {
		st["handshake"] = l.handshake.Unix()
	}
	b, _ := json.Marshal(st)
	if string(b) != l.last && l.c.Status != "" {
		writeFile(l.c.Status, b)
		l.last = string(b)
	}
}

func (l *link) run(ctx context.Context, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := l.step(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-l.kick:
			if l.connected.Load() {
				continue // an address change does not break a tunnel, the server follows it
			}
			l.resolved = time.Time{}
			if err := l.restart(ctx, l.addr); err != nil {
				return err
			}
		case <-t.C:
		}
	}
}
