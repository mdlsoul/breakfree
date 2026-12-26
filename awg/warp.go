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
// Ordinary WireGuard servers (including WARP) only accept changes that the client alone decides:
// junk packets before the handshake, timers and padding inside the encrypted part.
func clientMasks() []mask {
	quic := "Jc = 4\nJmin = 40\nJmax = 70\nI1 = <b 0x" + hex.EncodeToString(quicInitial) + ">\n"
	return []mask{
		{"quic", quic},
		{"simple", "Jc = 8\nJmin = 64\nJmax = 300\n"},
		{"strong", quic + "ContentPaddingAddition = 10-100\nRekeyAfterTime = 90-140\nRekeyTimeout = 4-7\n"},
	}
}

func validMask(name string) bool {
	switch name {
	case "", "auto", "quic", "simple", "strong", "none", "custom":
		return true
	}
	return false
}

func (c *runConfig) expand() {
	if c.Warp {
		c.Ports = []int{c.Port}
		for _, p := range warpPorts {
			if !slices.Contains(c.Ports, p) {
				c.Ports = append(c.Ports, p)
			}
		}
		if c.Keepalive == "" || c.Keepalive == "0" {
			c.Keepalive = "22-30"
		}
	}
	m := c.Mask
	if m == "" {
		if c.Warp {
			m = "auto"
		} else {
			m = "custom"
		}
	}
	// Old awg.uc (<1.1.0) sent mask="auto" on every non-WARP node without client_mask=true.
	// Keep legacy behavior (server params or plain WireGuard, no auto-masking) during separate upgrades.
	if !c.Warp && !c.ClientMask {
		m = "custom"
	}
	switch m {
	case "auto":
		c.Masks = clientMasks()
		if !c.Warp {
			c.Masks = append(c.Masks, mask{"none", ""})
		}
	case "quic", "simple", "strong":
		for _, preset := range clientMasks() {
			if preset.Name == m {
				c.Masks = []mask{preset}
				break
			}
		}
	case "none":
		c.Masks = []mask{{"none", ""}}
	case "custom":
		c.Masks = []mask{{"custom", c.Params}}
	}
}
