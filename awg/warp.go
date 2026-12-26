package main

import (
	_ "embed"
	"encoding/hex"
	"slices"
)

// A real QUIC Initial packet to www.google.com, sent before the handshake so that the connection looks like
// ordinary web traffic. From https://github.com/bol-van/zapret2 (MIT license).
//
//go:embed presets/quic_initial_www_google_com.bin
var quicInitial []byte

const warpKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

var warpPorts = []int{2408, 500, 4500, 1701, 854}

// The order of "auto". On networks that recognise WireGuard, "simple" connects and is cut off within a minute,
// so it comes after "quic".
//
// WARP runs ordinary WireGuard servers. So only what the client alone decides may differ from WireGuard:
// junk packets before the handshake, timers and padding inside the encrypted part.
func warpMasks() []mask {
	quic := "Jc = 4\nJmin = 40\nJmax = 70\nI1 = <b 0x" + hex.EncodeToString(quicInitial) + ">\n"
	return []mask{
		{"quic", quic},
		{"simple", "Jc = 8\nJmin = 64\nJmax = 300\n"},
		{"strong", quic + "ContentPaddingAddition = 10-100\nRekeyAfterTime = 90-140\nRekeyTimeout = 4-7\n"},
	}
}

func (c *runConfig) expand() {
	if !c.Warp {
		return
	}
	c.Ports = []int{c.Port}
	for _, p := range warpPorts {
		if !slices.Contains(c.Ports, p) {
			c.Ports = append(c.Ports, p)
		}
	}
	for _, m := range warpMasks() {
		if c.Mask == m.Name || c.Mask == "auto" || c.Mask == "" {
			c.Masks = append(c.Masks, m)
		}
	}
	if len(c.Masks) == 0 {
		c.Masks = []mask{{"custom", c.Params}}
	}
	if c.Keepalive == "" || c.Keepalive == "0" {
		c.Keepalive = "22-30"
	}
}
