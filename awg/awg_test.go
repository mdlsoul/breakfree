package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

func keys(t *testing.T) (string, string) {
	t.Helper()
	priv, pub, err := genkey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

const obf = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <b 0xce0000000108><r 32><t>\n"

func conf(priv, pub, inter, peer string) string {
	return "[Interface]\nPrivateKey = " + priv + "\nAddress = 172.16.0.2/32, 2001:db8::2/128\nDNS = 1.1.1.1, lan\n" + inter +
		"\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = VPN.example.org:854\n" + peer
}

func TestImportConf(t *testing.T) {
	priv, pub := keys(t)
	in := "\ufeff" + strings.ReplaceAll(conf(priv, pub, "MTU = 1280\nListenPort = 5\nI2 =\n"+obf, "PersistentKeepalive = 25\n"), "\n", "\r\n")
	c, err := parseAny([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if c.Host != "vpn.example.org" || c.Port != 854 || c.MTU != 1280 || c.Keepalive != "25" || len(c.Address) != 2 || len(c.DNS) != 1 {
		t.Fatalf("%+v", c)
	}
	if c.Params != obf {
		t.Fatalf("params changed:\n%s", c.Params)
	}
}

func TestImportRejects(t *testing.T) {
	priv, pub := keys(t)
	big := "I1 = <r 1453>\n"
	for name, in := range map[string]string{
		"command":        conf(priv, pub, "PostUp = reboot\n", ""),
		"unknown":        conf(priv, pub, "Secret = "+priv+"\n", ""),
		"two peers":      conf(priv, pub, "", "[Peer]\nPublicKey = "+pub+"\n"),
		"twice":          conf(priv, pub, "PrivateKey = "+priv+"\n", ""),
		"bad key":        conf("AAAA", pub, "", ""),
		"zero key":       conf(base64.StdEncoding.EncodeToString(make([]byte, 32)), pub, "", ""),
		"packet size":    conf(priv, pub, big, ""),
		"packet tag":     conf(priv, pub, "I1 = <b 0x00>; reboot\n", ""),
		"junk order":     conf(priv, pub, "Jc = 1\nJmin = 90\nJmax = 10\n", ""),
		"headers":        conf(priv, pub, "H1 = 5-10\nH2 = 7\n", ""),
		"header 2^32":    conf(priv, pub, "H1 = 4294967296\n", ""),
		"header key":     conf(priv, pub, "HeaderProtectionKey = "+pub+"\n", ""),
		"negative":       conf(priv, pub, "Jc = -1\n", ""),
		"endpoint":       strings.Replace(conf(priv, pub, "", ""), "VPN.example.org:854", "127.0.0.1:854", 1),
		"port":           strings.Replace(conf(priv, pub, "", ""), ":854", ":70000", 1),
		"endpoint chars": strings.Replace(conf(priv, pub, "", ""), "VPN.example.org", "a b$(id)", 1),
		"no peer":        "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.0.0.2\n",
		"empty":          "",
		"too large":      strings.Repeat("#", maxInput+1),
		"link garbage":   "vpn://%%%",
		"link json":      "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(`{"api_key":"x"}`)),
	} {
		c, err := parseAny([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted: %+v", name, c)
			continue
		}
		if strings.Contains(err.Error(), priv) || strings.Contains(err.Error(), "reboot") {
			t.Errorf("%s: the error repeats the input: %v", name, err)
		}
	}
}

type fakeNet struct {
	tunnelNet
	lookups int
	dialed  []string
}

func (f *fakeNet) LookupContextHost(context.Context, string) ([]string, error) {
	f.lookups++
	return []string{"2001:db8::1", "192.0.2.1", "192.0.2.2"}, nil
}

func (f *fakeNet) DialContext(_ context.Context, _, a string) (net.Conn, error) {
	f.dialed = append(f.dialed, a)
	if a == "192.0.2.1:443" {
		return nil, io.EOF
	}
	c, _ := net.Pipe()
	return c, nil
}

func TestDialName(t *testing.T) {
	f := &fakeNet{}
	s := &socksServer{net: f, v4: netip.MustParseAddr("10.0.0.2")}
	for i := 0; i < 2; i++ {
		if _, err := s.dial(context.Background(), "example.org", "443"); err != nil {
			t.Fatal(err)
		}
	}
	if f.lookups != 1 || strings.Join(f.dialed, " ") != "192.0.2.1:443 192.0.2.2:443 192.0.2.1:443 192.0.2.2:443" {
		t.Fatal(f.lookups, f.dialed)
	}
}

func link64(t *testing.T, doc any, size int) string {
	t.Helper()
	b, _ := json.Marshal(doc)
	if size < 0 {
		size = len(b)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(size))
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write(b)
	w.Close()
	return "vpn://" + base64.RawURLEncoding.EncodeToString(append(out, z.Bytes()...))
}

func TestImportLink(t *testing.T) {
	priv, pub := keys(t)
	last, _ := json.Marshal(map[string]any{"config": strings.Replace(conf(priv, pub, obf, ""), "1.1.1.1", "$PRIMARY_DNS", 1), "mtu": "1280"})
	doc := map[string]any{"containers": []any{map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": string(last)}}}, "description": "x"}
	c, err := parseAny([]byte(link64(t, doc, -1) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.PrivateKey != priv || c.Params != obf || c.DNS[0] != "1.1.1.1" {
		t.Fatalf("%+v", c)
	}
	for _, size := range []int{1, 1 << 30} {
		if _, err := parseAny([]byte(link64(t, doc, size))); err == nil {
			t.Errorf("wrong length %d accepted", size)
		}
	}
	bomb := link64(t, map[string]string{"x": strings.Repeat("a", maxInflated*8)}, maxInflated)
	if _, err := parseLink(bomb); err == nil {
		t.Error("inflation bomb accepted")
	}
}

type fakeDevice struct {
	sets      []string
	handshake time.Time
	downs     int
	tx        int
}

func (f *fakeDevice) IpcSet(s string) error { f.sets = append(f.sets, s); return nil }
func (f *fakeDevice) IpcGet() (string, error) {
	n := int64(0)
	if !f.handshake.IsZero() {
		n = f.handshake.Unix()
	}
	return fmt.Sprintf("private_key=00\nlast_handshake_time_sec=%d\ntx_bytes=%d\n", n, f.tx), nil
}
func (f *fakeDevice) Up() error   { return nil }
func (f *fakeDevice) Down() error { f.downs++; f.handshake = time.Time{}; return nil }

func newTestLink(t *testing.T) (*link, *fakeDevice, *time.Time) {
	priv, pub := keys(t)
	c := &runConfig{Masks: []mask{{"simple", obf}, {"strong", obf + "ContentPaddingAddition = 10-100\n"}}, Ports: []int{2408, 500},
		Choice: filepath.Join(t.TempDir(), "choice")}
	c.Tunnel = Tunnel{PrivateKey: priv, PublicKey: pub, Host: "warp.example", Port: 2408, AllowedIPs: []string{"0.0.0.0/0"}}
	f := &fakeDevice{}
	l := newLink(c, f)
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	l.reachable = func(ip netip.Addr) bool { return ip != netip.MustParseAddr("192.0.2.9") }
	l.resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.1")}, nil
	}
	return l, f, &now
}

func TestLinkKeepsWhatWorks(t *testing.T) {
	l, f, now := newTestLink(t)
	l.good, l.seen = 0, true
	ctx := context.Background()
	tick := func(d time.Duration) {
		for end := now.Add(d); now.Before(end); *now = now.Add(time.Second) {
			if err := l.step(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	tick(31 * time.Second)
	if len(f.sets) != 1 || l.up() {
		t.Fatalf("moved on too early: %d", len(f.sets))
	}
	f.handshake = *now // the answer comes late, as from WARP after a reconnect
	tick(3 * time.Second)
	if !l.up() || l.variants[l.cur].Port != 2408 {
		t.Fatal("not connected on the first port")
	}
	for i := 0; i < 30; i++ { // an hour of work
		f.handshake = *now
		tick(2 * time.Minute)
	}
	if len(f.sets) != 1 || f.downs != 0 {
		t.Fatalf("a working tunnel was touched: %d %d", len(f.sets), f.downs)
	}
	f.handshake = *now
	tick(lost + 30*time.Second)
	if l.up() || len(f.sets) != 1 {
		t.Fatal("a lost tunnel must stay on its variant first")
	}
	tick(30 * time.Second)
	if len(f.sets) != 2 {
		t.Fatalf("no other variant tried: %d", len(f.sets))
	}
}

func TestLinkTriesAllThenRests(t *testing.T) {
	l, f, now := newTestLink(t)
	ctx := context.Background()
	for i := 0; i < 4*12+3; i++ { // a new key: no need to be patient
		l.step(ctx)
		*now = now.Add(time.Second)
	}
	if len(f.sets) != 4 {
		t.Fatalf("%d variants tried, want 4", len(f.sets))
	}
	if !strings.Contains(f.sets[2], ":500\n") || !strings.Contains(f.sets[1], "content_padding_addition=10-100") {
		t.Fatal("wrong order of variants")
	}
	for _, s := range f.sets {
		if !strings.Contains(s, "endpoint=192.0.2.1:") {
			t.Fatal("tried an address without a route, or IPv6 before IPv4")
		}
	}
	for n := len(f.sets); len(f.sets) == n; *now = now.Add(time.Second) {
		l.step(ctx)
	}
	if !strings.Contains(f.sets[len(f.sets)-1], "endpoint=[2001:db8::1]:") {
		t.Fatal("the second round must try the next address")
	}
	f.handshake = *now
	l.step(ctx)
	if !l.up() {
		t.Fatal("an answer during the pause was ignored")
	}
	first := l.cur
	for i := 0; i < 200; i++ {
		f.handshake = *now
		l.step(ctx)
		*now = now.Add(time.Second)
	}
	f.handshake = time.Time{}
	*now = now.Add(time.Hour)
	l.restart(ctx, 0)
	if l.cur != first || l.up() {
		t.Fatal("a new round must start with what worked")
	}
	again := newLink(l.c, f)
	if again.cur != l.cur || again.cur == 0 {
		t.Fatal("the working variant was not remembered")
	}
}

// A real tunnel over loopback: AmneziaWG server in another userspace stack, then TCP and UDP through SOCKS5.
func TestTunnelEndToEnd(t *testing.T) {
	sPriv, sPub := keys(t)
	cPriv, cPub := keys(t)
	server := "Jc = 3\nJmin = 10\nJmax = 50\nS1 = 15\nS2 = 25\nS3 = 12\nS4 = 14\nH1 = 100-200\nH2 = 300-400\nH3 = 500\nH4 = 600-700\nI1 = <b 0xce00><r 20>\n"

	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	sdev := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer sdev.Close()
	m, err := parseParams(server)
	if err != nil {
		t.Fatal(err)
	}
	set := "private_key=" + hexKey(sPriv) + "\nlisten_port=0\n"
	for _, p := range params {
		if m[p.name] != "" {
			set += p.uapi + "=" + m[p.name] + "\n"
		}
	}
	if err := sdev.IpcSet(set + "public_key=" + hexKey(cPub) + "\nallowed_ip=10.9.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := sdev.Up(); err != nil {
		t.Fatal(err)
	}
	got, _ := sdev.IpcGet()
	port := 0
	for _, line := range strings.Split(got, "\n") {
		fmt.Sscanf(line, "listen_port=%d", &port)
	}
	echo, err := snet.ListenTCP(&net.TCPAddr{Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	udp, err := snet.ListenUDP(&net.UDPAddr{IP: net.IPv4(10, 9, 0, 1).To4(), Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, a, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			udp.WriteTo(b[:n], a)
		}
	}()

	c := &runConfig{User: "u", Pass: "p", Ports: []int{port}}
	c.Tunnel = Tunnel{PrivateKey: cPriv, PublicKey: sPub, Host: "127.0.0.1", AllowedIPs: []string{"0.0.0.0/0"}, Params: server}
	ctun, cnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	cdev := device.NewDevice(ctun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer cdev.Close()
	l := newLink(c, cdev)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.run(ctx, 50*time.Millisecond)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go (&socksServer{net: netAdapter{cnet}, v4: netip.MustParseAddr("10.9.0.2"), user: "u", pass: "p", ready: l.up}).serve(ln)
	for i := 0; i < 100 && !l.up(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !l.up() {
		t.Fatal("no handshake")
	}

	open := func(pass string, cmd byte) (net.Conn, []byte) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		c.Write(append([]byte{5, 1, 2, 1, 1, 'u', byte(len(pass))}, pass...))
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil || b[3] != 0 {
			c.Close()
			return nil, nil
		}
		c.Write([]byte{5, cmd, 0, 1, 10, 9, 0, 1, 0, 7})
		r := make([]byte, 10)
		if _, err := io.ReadFull(c, r); err != nil || r[1] != 0 {
			t.Fatal("refused", err, r)
		}
		return c, r
	}
	if c, _ := open("wrong", 1); c != nil {
		t.Fatal("a wrong password was accepted")
	}
	tc, _ := open("p", 1)
	defer tc.Close()
	want := bytes.Repeat([]byte("0123456789abcdef"), 64<<10)
	go func() { tc.Write(want); tc.(*net.TCPConn).CloseWrite() }()
	back, err := io.ReadAll(tc)
	if err != nil || !bytes.Equal(back, want) {
		t.Fatalf("TCP echo: %d of %d bytes, %v", len(back), len(want), err)
	}

	uc, r := open("p", 3)
	defer uc.Close()
	u, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", binary.BigEndian.Uint16(r[8:])))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(5 * time.Second))
	msg := append([]byte{0, 0, 0, 1, 10, 9, 0, 1, 0, 7}, "hello"...)
	u.Write(msg)
	b := make([]byte, 100)
	n, err := u.Read(b)
	if err != nil || !bytes.Equal(b[:n], msg) {
		t.Fatalf("UDP echo: %q %v", b[:n], err)
	}

	sdev.Close()
	l.connected.Store(false) // as after a lost handshake: refused at once, not after a timeout
	d, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetDeadline(time.Now().Add(3 * time.Second))
	d.Write([]byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 1, 0, 1, 10, 9, 0, 1, 0, 7})
	rest := make([]byte, 6)
	if _, err := io.ReadFull(d, rest); err != nil || rest[5] != replyUnreachable {
		t.Fatalf("not refused: %v %v", rest, err)
	}
}

func TestCheck(t *testing.T) {
	priv, pub := keys(t)
	tun, err := parseConf(conf(priv, pub, obf, ""))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*runConfig){
		"":           func(*runConfig) {},
		"key":        func(c *runConfig) { c.PrivateKey += "\npersistent_keepalive_interval=1" },
		"host":       func(c *runConfig) { c.Host = "a b" },
		"port":       func(c *runConfig) { c.Port = 0 },
		"other port": func(c *runConfig) { c.Ports = []int{99999} },
		"address":    func(c *runConfig) { c.Address = nil },
		"mtu":        func(c *runConfig) { c.MTU = 9000 },
		"keepalive":  func(c *runConfig) { c.Keepalive = "25\nprivate_key=00" },
		"mask":       func(c *runConfig) { c.Masks = []mask{{"x", "Jc = 1\nnonsense = 1"}} },
	} {
		c := &runConfig{Tunnel: *tun}
		change(c)
		if err := c.check(); (err == nil) != (name == "") {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestWarp(t *testing.T) {
	priv, _ := keys(t)
	tun, err := parseConf(conf(priv, warpKey, "", ""))
	if err != nil || !tun.Warp {
		t.Fatal(err, tun)
	}
	for mask, want := range map[string]int{"auto": 15, "simple": 5, "quic": 5, "strong": 5, "custom": 5} {
		c := &runConfig{Tunnel: *tun, Mask: mask}
		c.expand()
		if err := c.check(); err != nil {
			t.Fatal(mask, err)
		}
		l := newLink(c, &fakeDevice{})
		if len(l.variants) != want || l.variants[0].Port != 854 || l.variants[want/5].Port != 2408 {
			t.Fatal(mask, len(l.variants))
		}
		if _, err := l.uapi(l.variants[want-1], netip.MustParseAddr("192.0.2.1")); err != nil {
			t.Fatal(mask, err)
		}
	}
}

func TestLinkWantsTraffic(t *testing.T) {
	l, f, now := newTestLink(t) // simple 2408, strong 2408, simple 500, strong 500
	ctx := context.Background()
	works, away := map[int]bool{0: true}, false
	l.probe = func(context.Context) bool { return works[l.cur] }
	run := func(d time.Duration) {
		for end := now.Add(d); now.Before(end); *now = now.Add(time.Second) {
			if !away {
				f.handshake = *now // every variant gets its handshake
			}
			l.step(ctx)
			time.Sleep(time.Millisecond) // the check runs beside
		}
	}
	run(20 * time.Second)
	if !l.up() || l.cur != 0 || l.good != -1 {
		t.Fatalf("up %v variant %d good %d: connected, but not proven yet", l.up(), l.cur, l.good)
	}
	// Cut off after a short time: its mask is not tried on other ports before the other masks are
	works, f.tx = map[int]bool{2: true, 3: true}, 5000
	run(60 * time.Second)
	if !l.up() || l.cur != 3 {
		t.Fatalf("up %v on variant %d, want the other mask on the other port", l.up(), l.cur)
	}
	run(3 * time.Minute)
	if l.good != 3 || len(l.cut) != 0 {
		t.Fatalf("good %d: a variant that lived for minutes must be remembered", l.good)
	}
	// The network is away for a moment: stay with what works
	works, away, f.tx = nil, true, 10000
	run(25 * time.Second)
	works, away = map[int]bool{0: true, 1: true, 2: true, 3: true}, false
	run(20 * time.Second)
	if !l.up() || l.cur != 3 {
		t.Fatalf("up %v on variant %d after a short outage", l.up(), l.cur)
	}
}

// A real device must forget the settings of the variant before.
func TestVariantsDoNotMix(t *testing.T) {
	priv, _ := keys(t)
	c := &runConfig{Mask: "auto", Tunnel: Tunnel{PrivateKey: priv, PublicKey: warpKey, Host: "192.0.2.1", Port: 2408, MTU: 1280,
		Address: []string{"10.0.0.2"}, AllowedIPs: []string{"0.0.0.0/0"}, Warp: true}}
	c.expand()
	if err := c.deviceCheck(); err != nil {
		t.Fatal(err)
	}
	tun, _, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	l := newLink(c, dev)
	state := func(i int) string {
		set, err := l.uapi(l.variants[i], netip.MustParseAddr("192.0.2.1"))
		if err == nil {
			err = dev.IpcSet(set)
		}
		if err != nil {
			t.Fatal(err)
		}
		got, _ := dev.IpcGet()
		return regexp.MustCompile("(?m)^tx_bytes=.*$").ReplaceAllString(got, "")
	}
	first := state(0)
	if state(len(l.variants)-1) == first {
		t.Fatal("all variants are the same")
	}
	if again := state(0); again != first {
		t.Fatalf("settings of another variant are left in the device:\n%.600s\nwant\n%.600s", again, first)
	}
}

func TestCheckAsksTheDevice(t *testing.T) {
	if _, err := parseParams("Jc = 0\nJmin = 55\nJmax = 12"); err == nil {
		t.Fatal("the device refuses this")
	}
}

// A client that goes away must not leave the connection open when the other side never ends it.
func TestHalfClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, c := net.Pipe()
		up, far := net.Pipe()
		s := &socksServer{net: fixedNet{conn: up}, v4: netip.MustParseAddr("10.0.0.2"), user: "u", pass: "p", ready: func() bool { return true }}
		done := make(chan struct{})
		go func() { s.handle(c); close(done) }()
		go io.Copy(io.Discard, far)
		client.Write([]byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 1, 0, 1, 10, 9, 0, 1, 0, 7})
		io.ReadFull(client, make([]byte, 14))
		client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Minute):
			t.Fatal("still open")
		}
		far.Close()
	})
}

type fixedNet struct {
	tunnelNet
	conn net.Conn
}

func (f fixedNet) DialContext(context.Context, string, string) (net.Conn, error) { return f.conn, nil }
