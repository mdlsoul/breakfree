// Static test peer for lifecycle.sh. Only standard library dependencies.
package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// Answer the single-question probes sent by dnscrypt-proxy. Keep the question
// and transaction ID, drop EDNS, and return a short-lived address or NODATA.
func doh(w http.ResponseWriter, r *http.Request) {
	var q []byte
	if r.Method == "GET" {
		q, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	} else {
		q, _ = io.ReadAll(io.LimitReader(r.Body, 4096))
	}
	i := 12
	var labels []string
	for i < len(q) && q[i] != 0 {
		end := i + 1 + int(q[i])
		if end > len(q) || q[i] > 63 {
			http.Error(w, "bad label", 400)
			return
		}
		labels = append(labels, string(q[i+1:end]))
		i = end
	}
	if i+5 > len(q) {
		http.Error(w, "bad query", 400)
		return
	}
	name := strings.ToLower(strings.Join(labels, "."))
	typ := binary.BigEndian.Uint16(q[i+1:])
	fmt.Println(name, typ)
	var data []byte
	switch typ {
	case 1:
		data = net.ParseIP("203.0.113.9").To4()
	case 28:
		data = net.ParseIP("2001:db8:b::9")
	case 2:
		data = []byte{2, 'n', 's', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0}
	}
	msg := q[:i+5]
	copy(msg[2:], []byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
	// dnscrypt-proxy checks that a random nonexistent name returns NXDOMAIN.
	if strings.HasSuffix(name, ".test.dnscrypt") {
		msg[3] = 0x83
		data = nil
	}
	if len(data) > 0 {
		msg[7] = 1
		msg = append(msg, 0xc0, 12, 0, byte(typ), 0, 1, 0, 0, 0, 1, 0, byte(len(data)))
		msg = append(msg, data...)
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(msg)
}

// Go chooses DNS framing from the returned connection type. Never consult
// resolv.conf, accept a timeout as an answer or parse the server address.
func lookup(network, server, family, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(server, "53"))
	}}
	ips, err := resolver.LookupNetIP(ctx, family, name+".")
	check(err)
	for _, ip := range ips {
		fmt.Println(ip)
	}
}

// Deliberately no reconnect. Each recorded frame made a complete round trip.
func stream(addr string) {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	check(err)
	defer c.Close()
	for i := uint64(1); ; i++ {
		check(c.SetDeadline(time.Now().Add(3 * time.Second)))
		check(binary.Write(c, binary.BigEndian, i))
		var got uint64
		check(binary.Read(c, binary.BigEndian, &got))
		if got != i {
			log.Fatal("wrong frame")
		}
		fmt.Println(i)
		time.Sleep(40 * time.Millisecond)
	}
}

func main() {
	switch os.Args[1] {
	case "wan":
		ln, err := net.Listen("tcp4", "192.0.2.9:443")
		check(err)
		go func() {
			for {
				c, err := ln.Accept()
				check(err)
				go func() {
					defer c.Close()
					io.Copy(c, c)
				}()
			}
		}()
		go func() {
			check(http.ListenAndServe(":80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host, _, _ := net.SplitHostPort(r.RemoteAddr)
				fmt.Fprintln(w, host)
			})))
		}()
		check(http.ListenAndServeTLS("10.77.0.2:443", "/tmp/ca.pem", "/tmp/key.pem", http.HandlerFunc(doh)))
	case "stream":
		stream(os.Args[2])
	case "dns":
		lookup(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	case "connect":
		c, err := net.DialTimeout("tcp", os.Args[2], 2*time.Second)
		check(err)
		c.Close()
	default:
		log.Fatal("unknown mode")
	}
}
