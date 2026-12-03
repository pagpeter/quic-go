package quic

import (
	"slices"
	"sync"
	"time"

	"github.com/pagpeter/quic-go/internal/monotime"
	"github.com/pagpeter/quic-go/internal/protocol"
)

// ReceivedPacketInfo describes a packet received from the peer. The
// connection keeps the first Config.RecordReceivedPackets of them.
type ReceivedPacketInfo struct {
	// Type is "Initial", "Handshake", "0-RTT" or "1-RTT".
	Type string
	// FirstByte is the packet's first byte with header protection removed.
	FirstByte byte
	// Version, SrcConnIDLen and TokenLen are only set for long header packets.
	Version         Version
	DestConnIDLen   int
	SrcConnIDLen    int
	TokenLen        int
	PacketNumber    int64
	PacketNumberLen int
	// Size is the size of the QUIC packet, DatagramSize that of the UDP
	// datagram it arrived in, and DatagramIndex its position among the
	// packets coalesced into that datagram.
	Size          int
	DatagramSize  int
	DatagramIndex int
	ECN           string
	// Time is when the packet arrived, relative to the first recorded packet.
	Time time.Duration
	// Payload holds the packet's decrypted frames.
	Payload []byte
}

type packetRecorder struct {
	mx      sync.Mutex
	start   monotime.Time
	packets []ReceivedPacketInfo
}

func (r *packetRecorder) record(limit int, info ReceivedPacketInfo, rcvTime monotime.Time, payload []byte) {
	r.mx.Lock()
	defer r.mx.Unlock()
	if len(r.packets) >= limit {
		return
	}
	if len(r.packets) == 0 {
		r.start = rcvTime
	}
	info.Time = rcvTime.Sub(r.start)
	// The packet buffer is reused once the packet has been handled.
	info.Payload = slices.Clone(payload)
	r.packets = append(r.packets, info)
}

// ReceivedPackets returns the packets kept because of
// Config.RecordReceivedPackets, in the order they were processed. A packet
// that could not be decrypted on arrival is processed once its keys are
// available.
func (c *Conn) ReceivedPackets() []ReceivedPacketInfo {
	c.packetRecorder.mx.Lock()
	defer c.packetRecorder.mx.Unlock()
	return slices.Clone(c.packetRecorder.packets)
}

func (c *Conn) recordLongHeaderPacket(p receivedPacket, packet *unpackedPacket) {
	hdr := packet.hdr
	var typ string
	switch hdr.Type {
	case protocol.PacketTypeInitial:
		typ = "Initial"
	case protocol.PacketTypeHandshake:
		typ = "Handshake"
	case protocol.PacketType0RTT:
		typ = "0-RTT"
	default:
		typ = hdr.Type.String()
	}
	c.packetRecorder.record(c.config.RecordReceivedPackets, ReceivedPacketInfo{
		Type:            typ,
		FirstByte:       p.data[0],
		Version:         hdr.Version,
		DestConnIDLen:   hdr.DestConnectionID.Len(),
		SrcConnIDLen:    hdr.SrcConnectionID.Len(),
		TokenLen:        len(hdr.Token),
		PacketNumber:    int64(hdr.PacketNumber),
		PacketNumberLen: int(hdr.PacketNumberLen),
		Size:            int(p.Size()),
		DatagramSize:    int(p.datagramSize),
		DatagramIndex:   int(p.datagramIndex),
		ECN:             p.ecn.String(),
	}, p.rcvTime, packet.data)
}

func (c *Conn) recordShortHeaderPacket(p receivedPacket, destConnID protocol.ConnectionID, pn protocol.PacketNumber, pnLen protocol.PacketNumberLen, payload []byte) {
	c.packetRecorder.record(c.config.RecordReceivedPackets, ReceivedPacketInfo{
		Type:            "1-RTT",
		FirstByte:       p.data[0],
		DestConnIDLen:   destConnID.Len(),
		PacketNumber:    int64(pn),
		PacketNumberLen: int(pnLen),
		Size:            int(p.Size()),
		DatagramSize:    int(p.datagramSize),
		DatagramIndex:   int(p.datagramIndex),
		ECN:             p.ecn.String(),
	}, p.rcvTime, payload)
}
