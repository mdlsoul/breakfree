// testpeer is the other end of the tunnel in the integration tests: an AmneziaWG server in user space that
// connects its clients to the addresses of the network namespace it runs in. Not part of any package.
//
//	testpeer CONFIG.json   {"private_key": "", "port": 51820, "uapi": "jc=4\n", "clients": [{"key": "", "ip": "10.9.0.2"}]}
//	                       with "api": "10.77.0.2:8090" also a fake of the WARP registration
package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type client struct {
	Key string `json:"key"`
	IP  string `json:"ip"`
}

type config struct {
	PrivateKey string   `json:"private_key"`
	PublicKey  string   `json:"public_key"`
	Port       int      `json:"port"`
	UAPI       string   `json:"uapi"`
	Clients    []client `json:"clients"`
	API        string   `json:"api"`
}

const mtu = 1280

type netTun struct {
	ep     *channel.Endpoint
	in     chan *buffer.View
	events chan tun.Event
	once   sync.Once
	closed chan struct{}
}

func (t *netTun) WriteNotify() {
	p := t.ep.Read()
	if p == nil {
		return
	}
	v := p.ToView()
	p.DecRef()
	select {
	case t.in <- v:
	case <-t.closed:
	}
}

func (t *netTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case v := <-t.in:
		n, err := v.Read(bufs[0][offset:])
		sizes[0] = n
		return 1, err
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *netTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		if b[0]>>4 == 4 {
			t.ep.InjectInbound(header.IPv4ProtocolNumber, p)
		} else {
			t.ep.InjectInbound(header.IPv6ProtocolNumber, p)
		}
		p.DecRef()
	}
	return len(bufs), nil
}

func (t *netTun) File() *os.File           { return nil }
func (t *netTun) MTU() (int, error)        { return mtu, nil }
func (t *netTun) Name() (string, error)    { return "peer", nil }
func (t *netTun) Events() <-chan tun.Event { return t.events }
func (t *netTun) BatchSize() int           { return 1 }
func (t *netTun) Close() error             { t.once.Do(func() { close(t.closed) }); return nil }

func newTun() *netTun {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t := &netTun{ep: channel.New(1024, mtu, ""), in: make(chan *buffer.View, 1024), events: make(chan tun.Event, 1), closed: make(chan struct{})}
	t.ep.AddNotify(t)
	if err := s.CreateNIC(1, t.ep); err != nil {
		log.Fatal(err)
	}
	// Answer for every address
	s.SetPromiscuousMode(1, true)
	s.SetSpoofing(1, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 4096, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		out, err := net.DialTimeout("tcp", target(id), 5*time.Second)
		if err != nil {
			r.Complete(true)
			return
		}
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		r.Complete(terr != nil)
		if terr != nil {
			out.Close()
			return
		}
		join(gonet.NewTCPConn(&wq, ep), out, 0)
	}).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, func(r *udp.ForwarderRequest) {
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			return
		}
		out, err := net.Dial("udp", target(r.ID()))
		if err != nil {
			ep.Close()
			return
		}
		go join(gonet.NewUDPConn(s, &wq, ep), out, 30*time.Second)
	}).HandlePacket)
	t.events <- tun.EventUp
	return t
}

func target(id stack.TransportEndpointID) string {
	return net.JoinHostPort(net.IP(id.LocalAddress.AsSlice()).String(), fmt.Sprint(id.LocalPort))
}

func join(a, b net.Conn, idle time.Duration) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		b := make([]byte, 4096)
		for {
			if idle > 0 {
				src.SetReadDeadline(time.Now().Add(idle))
			}
			n, err := src.Read(b)
			if n > 0 {
				if _, err := dst.Write(b[:n]); err != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if w, ok := dst.(interface{ CloseWrite() error }); ok {
			w.CloseWrite()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

func hexKey(v string) string {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		log.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	var c config
	if err != nil || json.Unmarshal(raw, &c) != nil {
		log.Fatal("cannot read the config")
	}
	dev := device.NewDevice(newTun(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "peer: "))
	peer := func(cl client) string {
		return "public_key=" + hexKey(cl.Key) + "\nallowed_ip=" + cl.IP + "/32\n"
	}
	set := fmt.Sprintf("private_key=%s\nlisten_port=%d\n%s", hexKey(c.PrivateKey), c.Port, c.UAPI)
	for _, cl := range c.Clients {
		set += peer(cl)
	}
	if err := dev.IpcSet(set); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	if c.API == "" {
		select {}
	}
	conf := map[string]any{
		"interface": map[string]any{"addresses": map[string]string{"v4": "172.16.0.2", "v6": "2001:db8:9::2"}},
		"peers":     []any{map[string]string{"public_key": c.PublicKey}},
	}
	log.Fatal(http.ListenAndServe(c.API, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Printf("%s %s %s\n", r.Method, r.URL.Path, body)
		var q struct {
			Key  string `json:"key"`
			Warp bool   `json:"warp_enabled"`
		}
		json.Unmarshal(body, &q)
		switch {
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/reg") && q.Key != "":
			if err := dev.IpcSet(peer(client{q.Key, "172.16.0.2"})); err != nil {
				http.Error(w, "{}", 400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"id": "t.1234", "token": "token-1234", "config": conf})
		case r.Method == "PATCH" && strings.HasSuffix(r.URL.Path, "/reg/t.1234") && q.Warp && r.Header.Get("Authorization") == "Bearer token-1234":
			json.NewEncoder(w).Encode(map[string]any{"config": conf})
		default:
			http.Error(w, "{}", 400)
		}
	})))
}
