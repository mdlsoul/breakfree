package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxInput    = 64 << 10
	maxInflated = 256 << 10
)

// Tunnel is one client configuration with one peer. `import` prints it, awg.uc stores it in a UCI node.
type Tunnel struct {
	PrivateKey   string   `json:"private_key"`
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"`
	Address      []string `json:"address"`
	DNS          []string `json:"dns,omitempty"`
	MTU          int      `json:"mtu"`
	AllowedIPs   []string `json:"allowed_ips"`
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	Keepalive    string   `json:"keepalive,omitempty"`
	// "Name = value" lines in the spelling of AmneziaWG config files
	Params string `json:"params,omitempty"`
	Warp   bool   `json:"warp,omitempty"` // the server is Cloudflare WARP
}

type kind int

const (
	number kind = iota // one unsigned number
	span               // a number or a range "a-b"
	flag               // true, false, 1, 0, on, off
	secret             // a 32 byte key
	packet             // a packet description: <b 0x..><r 16><t>
)

type param struct {
	name, uapi string
	kind       kind
	max        uint64
}

// Everything amneziawg-go accepts for the interface, versions 1.0 to 3.1
var params = []param{
	{"Jc", "jc", number, 128}, {"Jmin", "jmin", number, 1452}, {"Jmax", "jmax", number, 1452},
	{"S1", "s1", number, 1300}, {"S2", "s2", number, 1300}, {"S3", "s3", number, 1300}, {"S4", "s4", number, 1300},
	{"H1", "h1", span, 1<<32 - 1}, {"H2", "h2", span, 1<<32 - 1}, {"H3", "h3", span, 1<<32 - 1}, {"H4", "h4", span, 1<<32 - 1},
	{"I1", "i1", packet, 0}, {"I2", "i2", packet, 0}, {"I3", "i3", packet, 0}, {"I4", "i4", packet, 0}, {"I5", "i5", packet, 0},
	{"HeaderProtectionKey", "header_protection_key", secret, 0},
	{"ContentPaddingAddition", "content_padding_addition", span, 1024},
	{"RandomTrailers", "random_trailers", flag, 0}, {"DisableCookies", "disable_cookies", flag, 0},
	{"RekeyAfterTime", "rekey_after_time", span, 65535}, {"RekeyTimeout", "rekey_timeout", span, 60},
	{"RejectAfterTime", "reject_after_time", span, 65535}, {"KeepaliveTimeout", "keepalive_timeout", span, 600},
	{"MaxHandshakeAttempts", "max_handshake_attempts", span, 255},
}

// unset is the value that turns the parameter off in a device.
func (p *param) unset() string {
	switch {
	case p.kind == flag:
		return "false"
	case p.kind == secret:
		return strings.Repeat("0", 64)
	case p.kind == packet:
		return ""
	case p.name[0] == 'H' && len(p.name) == 2:
		return p.name[1:] // the message types of WireGuard: 1 to 4
	}
	return "0"
}

func findParam(name string) *param {
	for i := range params {
		if strings.EqualFold(params[i].name, name) {
			return &params[i]
		}
	}
	return nil
}

// lineError names the line and a known field, never the value: it may be a key.
type lineError struct {
	line  int
	field string
	what  string
}

func (e *lineError) Error() string {
	if e.line == 0 {
		return strings.TrimSpace(e.field + " " + e.what)
	}
	return strings.TrimSpace(fmt.Sprintf("line %d: %s %s", e.line, e.field, e.what))
}

func parseSpan(v string, max uint64) (lo, hi uint64, err error) {
	a, b, two := strings.Cut(v, "-")
	if !two {
		b = a
	}
	if lo, err = strconv.ParseUint(strings.TrimSpace(a), 10, 64); err == nil {
		hi, err = strconv.ParseUint(strings.TrimSpace(b), 10, 64)
	}
	if err != nil || lo > hi || hi > max {
		return 0, 0, errors.New("is out of range")
	}
	return lo, hi, nil
}

func parseKey(v string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(v)
	if err != nil || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) {
		return nil, errors.New("is not a valid key")
	}
	return b, nil
}

var tagRe = regexp.MustCompile(`^<(?:b (?:0x)?((?:[0-9a-fA-F]{2})+)|(r|rd|rc) ([0-9]{1,4})|(t|c))>`)

func checkPacket(v string) error {
	size := 0
	for rest := v; rest != ""; {
		m := tagRe.FindStringSubmatch(rest)
		if m == nil {
			return errors.New("has an unknown packet description")
		}
		switch {
		case m[1] != "":
			size += len(m[1]) / 2
		case m[2] != "":
			n, _ := strconv.Atoi(m[3])
			size += n
		default:
			size += 4
		}
		rest = strings.TrimLeft(rest[len(m[0]):], " \t")
	}
	if size < 1 || size > 1452 {
		return errors.New("describes a packet of a wrong size")
	}
	return nil
}

// normal checks a value and returns how amneziawg-go wants it. Empty: the parameter is off.
func (p *param) normal(v string) (string, error) {
	switch p.kind {
	case number:
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n > p.max {
			return "", errors.New("is out of range")
		}
		return strconv.FormatUint(n, 10), nil
	case span:
		if strings.EqualFold(v, "off") || strings.EqualFold(v, "(off)") {
			return "", nil
		}
		lo, hi, err := parseSpan(v, p.max)
		if err != nil {
			return "", err
		}
		if lo == hi {
			return strconv.FormatUint(lo, 10), nil
		}
		return fmt.Sprintf("%d-%d", lo, hi), nil
	case flag:
		switch strings.ToLower(v) {
		case "1", "true", "on", "yes":
			return "true", nil
		case "0", "false", "off", "no":
			return "", nil
		}
		return "", errors.New("must be true or false")
	case secret:
		_, err := parseKey(v)
		return v, err
	}
	return v, checkPacket(v)
}

// parseParams reads "Name = value" lines into name -> value, in the order of the table.
func parseParams(text string) (map[string]string, error) {
	out := map[string]string{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		p := findParam(strings.TrimSpace(k))
		if !ok || p == nil {
			return nil, &lineError{i + 1, "", "is not an AmneziaWG parameter"}
		}
		if _, dup := out[p.name]; dup {
			return nil, &lineError{i + 1, p.name, "is given twice"}
		}
		n, err := p.normal(strings.TrimSpace(v))
		if err != nil {
			return nil, &lineError{i + 1, p.name, err.Error()}
		}
		out[p.name] = n
	}
	num := func(k string) int { n, _ := strconv.Atoi(out[k]); return n }
	if num("Jmin") > num("Jmax") || num("Jc") > 0 && num("Jmax") == 0 {
		return nil, &lineError{0, "Jmin", "must not be larger than Jmax"}
	}
	var heads [][2]uint64
	for i, k := range []string{"H1", "H2", "H3", "H4"} {
		v := out[k]
		if v == "" || v == "0" {
			v = strconv.Itoa(i + 1)
		}
		lo, hi, _ := parseSpan(v, 1<<32-1)
		for _, h := range heads {
			if lo <= h[1] && h[0] <= hi {
				return nil, &lineError{0, k, "overlaps another header"}
			}
		}
		heads = append(heads, [2]uint64{lo, hi})
	}
	if out["HeaderProtectionKey"] != "" {
		for _, k := range []string{"S1", "S2", "S3", "S4"} {
			if num(k) < 12 {
				return nil, &lineError{0, k, "must be at least 12 with HeaderProtectionKey"}
			}
		}
	}
	return out, nil
}

func formatParams(m map[string]string) string {
	var b strings.Builder
	for _, p := range params {
		if v := m[p.name]; v != "" {
			fmt.Fprintf(&b, "%s = %s\n", p.name, v)
		}
	}
	return b.String()
}

var hostRe = regexp.MustCompile(`^(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))*\.?$`)

func parseEndpoint(v string) (string, int, error) {
	i := strings.LastIndexByte(v, ':')
	if i < 1 {
		return "", 0, errors.New("needs an address and a port")
	}
	host := v[:i]
	port, err := strconv.ParseUint(v[i+1:], 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("has a wrong port")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	} else if strings.Contains(host, ":") {
		return "", 0, errors.New("needs brackets around an IPv6 address")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return "", 0, errors.New("is not a server address")
		}
		return a.String(), int(port), nil
	}
	if len(host) > 253 || !hostRe.MatchString(host) || regexp.MustCompile(`^[0-9.]+$`).MatchString(host) {
		return "", 0, errors.New("is not a server address")
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")), int(port), nil
}

func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

func parseConf(text string) (*Tunnel, error) {
	t := &Tunnel{MTU: 1280}
	var extra strings.Builder
	section, peers := "", 0
	seen := map[string]bool{}
	for i, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		n := i + 1
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			section = strings.ToLower(line)
			switch {
			case section == "[peer]":
				if peers++; peers > 1 {
					return nil, &lineError{n, "[Peer]", "is given twice, only one server is supported"}
				}
			case section != "[interface]":
				return nil, &lineError{n, "", "unknown section"}
			case seen[section]:
				return nil, &lineError{n, "[Interface]", "is given twice"}
			}
			seen[section] = true
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return nil, &lineError{n, "", "cannot be read"}
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if j := strings.Index(v, " #"); j >= 0 {
			v = strings.TrimSpace(v[:j])
		}
		id := section + strings.ToLower(k)
		list := id == "[interface]address" || id == "[interface]dns" || id == "[peer]allowedips"
		if seen[id] && !list {
			return nil, &lineError{n, "", "a setting is given twice"}
		}
		seen[id] = true
		fail := func(name string, err error) error { return &lineError{n, name, err.Error()} }
		switch id {
		case "[interface]privatekey":
			if _, err := parseKey(v); err != nil {
				return nil, fail("PrivateKey", err)
			}
			t.PrivateKey = v
		case "[interface]address":
			for _, a := range splitList(v) {
				p, err := netip.ParsePrefix(a)
				if err != nil {
					ip, err2 := netip.ParseAddr(a)
					if err2 != nil {
						return nil, fail("Address", errors.New("is not an IP address"))
					}
					p = netip.PrefixFrom(ip, ip.BitLen())
				}
				if ip := p.Addr(); ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.Zone() != "" {
					return nil, fail("Address", errors.New("cannot be used"))
				}
				t.Address = append(t.Address, p.Addr().Unmap().String())
			}
		case "[interface]dns":
			for _, a := range splitList(v) {
				// Search domains are allowed there too, they mean nothing here
				if ip, err := netip.ParseAddr(a); err == nil && len(t.DNS) < 4 {
					t.DNS = append(t.DNS, ip.String())
				}
			}
		case "[interface]mtu":
			m, err := strconv.Atoi(v)
			if err != nil || m < 576 || m > 1500 {
				return nil, fail("MTU", errors.New("must be 576 to 1500"))
			}
			t.MTU = m
		case "[interface]listenport", "[interface]table", "[interface]fwmark", "[interface]saveconfig":
			// Settings of the system the file was made for: breakfree does not need them
		case "[interface]preup", "[interface]postup", "[interface]predown", "[interface]postdown":
			return nil, &lineError{n, "", "commands in a config are not allowed"}
		case "[peer]publickey":
			if _, err := parseKey(v); err != nil {
				return nil, fail("PublicKey", err)
			}
			t.PublicKey = v
		case "[peer]presharedkey":
			if v == "" {
				continue
			}
			if _, err := parseKey(v); err != nil {
				return nil, fail("PresharedKey", err)
			}
			t.PresharedKey = v
		case "[peer]allowedips":
			for _, a := range splitList(v) {
				p, err := netip.ParsePrefix(a)
				if err != nil {
					ip, err2 := netip.ParseAddr(a)
					if err2 != nil {
						return nil, fail("AllowedIPs", errors.New("is not a network"))
					}
					p = netip.PrefixFrom(ip, ip.BitLen())
				}
				if len(t.AllowedIPs) >= 4096 {
					return nil, fail("AllowedIPs", errors.New("has too many networks"))
				}
				t.AllowedIPs = append(t.AllowedIPs, p.Masked().String())
			}
		case "[peer]endpoint":
			h, p, err := parseEndpoint(v)
			if err != nil {
				return nil, fail("Endpoint", err)
			}
			t.Host, t.Port = h, p
		case "[peer]persistentkeepalive":
			if strings.EqualFold(v, "off") || v == "0" {
				t.Keepalive = "0"
				continue
			}
			if _, _, err := parseSpan(v, 65535); err != nil {
				return nil, fail("PersistentKeepalive", err)
			}
			t.Keepalive = strings.ReplaceAll(v, " ", "")
		default:
			p := findParam(k)
			if section != "[interface]" || p == nil {
				return nil, &lineError{n, "", "unknown setting"}
			}
			if v == "" {
				continue // files written by apps list unused packets as "I2 ="
			}
			if _, err := p.normal(v); err != nil {
				return nil, fail(p.name, err)
			}
			fmt.Fprintf(&extra, "%s = %s\n", p.name, v)
		}
	}
	for _, m := range []struct {
		name string
		ok   bool
	}{{"PrivateKey", t.PrivateKey != ""}, {"Address", len(t.Address) > 0}, {"PublicKey", t.PublicKey != ""}, {"Endpoint", t.Host != ""}} {
		if !m.ok {
			return nil, &lineError{0, m.name, "is missing"}
		}
	}
	if len(t.AllowedIPs) == 0 {
		t.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	m, err := parseParams(extra.String())
	if err != nil {
		var le *lineError
		if errors.As(err, &le) {
			le.line = 0 // counted in the extracted text
		}
		return nil, err
	}
	t.Params, t.Warp = formatParams(m), t.PublicKey == warpKey
	return t, nil
}

var errNoClient = errors.New("this link has no AmneziaWG client settings")

// A vpn:// link is base64url of JSON, usually packed by Qt: 4 bytes of length and a zlib stream.
func parseLink(link string) (*Tunnel, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(strings.TrimPrefix(link, "vpn://")), "="))
	if err != nil {
		return nil, errors.New("the link is damaged")
	}
	if len(raw) > 6 && raw[0] != '{' {
		size := binary.BigEndian.Uint32(raw)
		z, err := zlib.NewReader(bytes.NewReader(raw[4:]))
		if err != nil || size > maxInflated {
			return nil, errors.New("the link is damaged")
		}
		out, err := io.ReadAll(io.LimitReader(z, int64(size)+1))
		if err != nil || len(out) != int(size) {
			return nil, errors.New("the link is damaged")
		}
		raw = out
	}
	var doc struct {
		Containers []map[string]json.RawMessage `json:"containers"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil, errNoClient
	}
	var found *Tunnel
	for _, c := range doc.Containers {
		for _, name := range []string{"awg", "wireguard"} {
			var proto struct {
				Last json.RawMessage `json:"last_config"`
			}
			if c[name] == nil || json.Unmarshal(c[name], &proto) != nil || proto.Last == nil {
				continue
			}
			last := []byte(proto.Last)
			var text string
			if json.Unmarshal(last, &text) == nil {
				last = []byte(text)
			}
			var client struct {
				Config string `json:"config"`
			}
			if json.Unmarshal(last, &client) != nil {
				client.Config = string(last) // some versions keep the plain file here
			}
			// The app fills these in when it connects
			conf := strings.NewReplacer("$PRIMARY_DNS", "1.1.1.1", "$SECONDARY_DNS", "1.0.0.1").Replace(client.Config)
			t, err := parseConf(conf)
			if err != nil {
				return nil, err
			}
			if found != nil {
				return nil, errors.New("the link has several AmneziaWG servers, export one of them")
			}
			found = t
		}
	}
	if found == nil {
		return nil, errNoClient
	}
	return found, nil
}

func parseAny(in []byte) (*Tunnel, error) {
	if len(in) > maxInput {
		return nil, errors.New("the file is too large")
	}
	s := string(in)
	if strings.HasPrefix(strings.TrimSpace(s), "vpn://") {
		return parseLink(strings.TrimSpace(s))
	}
	return parseConf(s)
}
