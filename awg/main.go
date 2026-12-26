// breakfree-awg runs one AmneziaWG client tunnel in a userspace network stack and offers it to the proxy core
// as a SOCKS5 server on the loopback address. There is no network interface and no route: when the tunnel or
// this process is gone, the core has nothing to connect to, so traffic for the tunnel cannot go direct.
//
//	breakfree-awg run CONFIG.json   run the tunnel described by awg.uc
//	breakfree-awg check CONFIG.json check such a file, print JSON
//	breakfree-awg import            read a .conf file or a vpn:// link from stdin, print JSON
//	breakfree-awg genkey            print a new key pair as JSON
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// runConfig is written by awg.uc.
type runConfig struct {
	Tunnel
	Listen     string `json:"listen"`
	User       string `json:"user"`
	Pass       string `json:"pass"`
	Mark       uint32 `json:"mark"`
	Resolver   string `json:"resolver"`              // DNS server of the router, for the endpoint name
	Status     string `json:"status"`                // state for the UI, no secrets
	Choice     string `json:"choice"`                // remembers what worked, on flash
	Mask       string `json:"mask"`                  // client-side mask preset: auto, simple, quic, strong, none, or custom (use params)
	ClientMask bool   `json:"client_mask,omitempty"` // set by breakfree >= 1.1.0 so older awg.uc (which always sent mask="auto") stays plain/custom on non-WARP nodes
	Masks      []mask `json:"-"`                     // variants to try when there is no answer
	Ports      []int  `json:"-"`
	MemoryMB   int64  `json:"memory_mb"`
	Lifetime   int    `json:"lifetime"` // seconds; only for tests of a node, then the file is removed too
}

type mask struct {
	Name   string `json:"name"`
	Params string `json:"params"`
}

func fail(err error) {
	json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "error": err.Error()})
	os.Exit(1)
}

func genkey() (priv, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	e := base64.StdEncoding
	return e.EncodeToString(k.Bytes()), e.EncodeToString(k.PublicKey().Bytes()), nil
}

// netAdapter gives netstack.Net the interface socks.go needs.
type netAdapter struct{ *netstack.Net }

func (n netAdapter) ListenPacket(a netip.AddrPort) (net.PacketConn, error) {
	return n.Net.ListenUDPAddrPort(a)
}

func load(path string) (*runConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &runConfig{}
	if json.Unmarshal(raw, c) != nil {
		return nil, errors.New("the file cannot be read")
	}
	c.expand()
	return c, c.check()
}

// check finds what would keep the tunnel from working. The messages never repeat a value.
func (c *runConfig) check() error {
	field := func(name string, err error) error { return &lineError{0, name, err.Error()} }
	if _, err := parseKey(c.PrivateKey); err != nil {
		return field("PrivateKey", err)
	}
	if _, err := parseKey(c.PublicKey); err != nil {
		return field("PublicKey", err)
	}
	if c.PresharedKey != "" {
		if _, err := parseKey(c.PresharedKey); err != nil {
			return field("PresharedKey", err)
		}
	}
	if _, _, err := parseEndpoint(net.JoinHostPort(c.Host, strconv.Itoa(c.Port))); err != nil {
		return field("Endpoint", err)
	}
	if len(c.Address) == 0 {
		return field("Address", errors.New("is missing"))
	}
	for _, a := range c.Address {
		if ip, err := netip.ParseAddr(a); err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.Zone() != "" {
			return field("Address", errors.New("is not a usable IP address"))
		}
	}
	for _, a := range c.AllowedIPs {
		if _, err := netip.ParsePrefix(a); err != nil {
			return field("AllowedIPs", errors.New("is not a network"))
		}
	}
	if c.MTU < 576 || c.MTU > 1500 {
		return field("MTU", errors.New("must be 576 to 1500"))
	}
	if c.Keepalive != "" {
		if _, _, err := parseSpan(c.Keepalive, 65535); err != nil {
			return field("PersistentKeepalive", err)
		}
	}
	for _, p := range c.Ports {
		if p < 1 || p > 65535 {
			return field("Endpoint", errors.New("has a wrong port"))
		}
	}
	if !validMask(c.Mask) {
		return field("Mask", errors.New("is unknown"))
	}
	for _, m := range append([]mask{{"", c.Params}}, c.Masks...) {
		if _, err := parseParams(m.Params); err != nil {
			return err
		}
	}
	return nil
}

// dataPasses asks a public Cloudflare address inside the tunnel for any answer (used when auto-selecting masks/ports, see link.probe).
func dataPasses(ctx context.Context, n *netstack.Net, v4 bool) bool {
	addr := "1.1.1.1:80"
	if !v4 {
		addr = "[2606:4700:4700::1111]:80"
	}
	c, err := n.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer c.Close()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	io.WriteString(c, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
	k, _ := c.Read(make([]byte, 512))
	return k > 0
}

// deviceCheck lets the library read the settings of every variant, without starting anything.
func (c *runConfig) deviceCheck() error {
	tun, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, 1280)
	if err != nil {
		return err
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	l := newLink(c, dev)
	for _, v := range l.variants {
		set, err := l.uapi(v, netip.MustParseAddr("192.0.2.1"))
		if err != nil {
			return err
		}
		// Without the server, or the device would try to reach it
		set, _, _ = strings.Cut(set, "replace_peers")
		if dev.IpcSet(set) != nil {
			return errors.New("AmneziaWG refused these parameters")
		}
	}
	return nil
}

func run(path string) error {
	c, err := load(path)
	if err != nil {
		return err
	}
	// Without a limit the packet buffers grow to more than 100 MB under load
	if c.MemoryMB <= 0 {
		c.MemoryMB = 32
	}
	debug.SetMemoryLimit(c.MemoryMB << 20)

	var addrs, dns []netip.Addr
	s := &socksServer{user: c.User, pass: c.Pass}
	for _, a := range c.Address {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return fmt.Errorf("address: %w", err)
		}
		addrs = append(addrs, ip)
		if ip.Is4() && !s.v4.IsValid() {
			s.v4 = ip
		} else if ip.Is6() && !s.v6.IsValid() {
			s.v6 = ip
		}
	}
	for _, a := range c.DNS {
		if ip, err := netip.ParseAddr(a); err == nil && (ip.Is4() && s.v4.IsValid() || ip.Is6() && s.v6.IsValid()) {
			dns = append(dns, ip)
		}
	}
	if len(dns) == 0 {
		if s.v4.IsValid() {
			dns = append(dns, netip.MustParseAddr("1.1.1.1"))
		} else {
			dns = append(dns, netip.MustParseAddr("2606:4700:4700::1111"))
		}
	}
	tun, inner, err := netstack.CreateNetTUN(addrs, dns, c.MTU)
	if err != nil {
		return err
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(f string, a ...any) { fmt.Fprintf(os.Stderr, "awg: "+f+"\n", a...) },
	})
	defer dev.Close()

	l, err := net.Listen("tcp4", c.Listen)
	if err != nil {
		return err
	}
	defer l.Close()
	link := newLink(c, dev)
	link.probe = func(ctx context.Context) bool { return dataPasses(ctx, inner, s.v4.IsValid()) }
	s.net, s.ready = netAdapter{inner}, link.up
	go s.serve(l)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if c.Lifetime > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(c.Lifetime)*time.Second)
		defer cancel()
		defer os.Remove(path)
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			select {
			case link.kick <- struct{}{}:
			default:
			}
		}
	}()
	err = link.run(ctx, time.Second)
	os.Remove(c.Status)
	return err
}

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch {
	case cmd == "run" && len(os.Args) == 3:
		if err := run(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "awg:", err)
			os.Exit(1)
		}
	case cmd == "check" && len(os.Args) == 3:
		c, err := load(os.Args[2])
		if err == nil {
			err = c.deviceCheck()
		}
		if err != nil {
			fail(err)
		}
		fmt.Println(`{"ok":true,"client_mask":true}`)
	case cmd == "import":
		in, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
		if err != nil {
			fail(err)
		}
		t, err := parseAny(in)
		if err != nil {
			fail(err)
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "tunnel": t})
	case cmd == "check-params":
		in, _ := io.ReadAll(io.LimitReader(os.Stdin, maxInput))
		m, err := parseParams(string(in))
		if err != nil {
			fail(err)
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "params": formatParams(m)})
	case cmd == "genkey":
		priv, pub, err := genkey()
		if err != nil {
			fail(err)
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "private_key": priv, "public_key": pub})
	case cmd == "version":
		fmt.Println("breakfree-awg", version)
	default:
		fmt.Fprintln(os.Stderr, strings.TrimSpace("usage: breakfree-awg run CONFIG.json | check CONFIG.json | import | check-params | genkey | version"))
		os.Exit(2)
	}
}

// Set by scripts/build-feed.sh
var version = "dev"
