// Package proxy implements PacketLink via a TCP/UDP socket proxy.
// No elevated capabilities are required; ICMP and raw guest traffic
// have no external reach via this backend.
package proxy
