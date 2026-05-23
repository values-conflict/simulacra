//go:build linux

// Package afpacket implements PacketLink via an AF_PACKET raw socket.
// Requires CAP_NET_RAW in the effective capability set.
package afpacket
