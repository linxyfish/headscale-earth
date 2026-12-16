package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/net/netutil"
	"tailscale.com/types/key"
)

func (d *DERPServer) accept(ctx context.Context, conn net.Conn, buffered *bufio.Reader, remote string) {
	c := &observedConn{Conn: conn, reader: conn, onForward: d.onForward}
	// A fast-start client's ClientInfo can already be in the HTTP reader.
	if buffered != nil && buffered.Buffered() != 0 {
		c.reader = netutil.NewDrainBufConn(conn, buffered)
	}
	// A nil Writer lets derpserver pool its buffers. Every flush, including
	// writes through its deadline writer, goes through c.Write.
	d.tailscaleDERP.Accept(ctx, c, bufio.NewReadWriter(bufio.NewReaderSize(c, 1024), nil), remote)
}

// derpserver serializes writes. It reads and authenticates ClientInfo before
// starting the packet writer, so target is immutable by the time it is used.
type observedConn struct {
	net.Conn
	reader    io.Reader
	onForward func(source, target key.NodePublic, size uint32)
	hello     [derp.FrameHeaderLen + derp.KeyLen]byte
	read      int
	target    key.NodePublic

	header    [derp.FrameHeaderLen]byte
	prefix    [derp.KeyLen + 4]byte // source and WireGuard type only
	have      int
	remaining uint32
	size      uint32
}

// NetConn preserves derpserver's access to TCP statistics.
func (c *observedConn) NetConn() net.Conn { return c.Conn }

func (c *observedConn) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	if c.read < len(c.hello) {
		c.read += copy(c.hello[c.read:], p[:n])
		if c.read == len(c.hello) && derp.FrameType(c.hello[0]) == derp.FrameClientInfo && binary.BigEndian.Uint32(c.hello[1:]) >= derp.KeyLen {
			c.target = key.NodePublicFromRaw32(mem.B(c.hello[derp.FrameHeaderLen:]))
		}
	}
	return n, err
}

func (c *observedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.observe(p[:n]) // a short write may still contain one or more whole frames
	return n, err
}

// observe handles both split and batched frames. Skip bodies in place, even
// for unknown frame types. Never allocate based on a declared frame length.
func (c *observedConn) observe(p []byte) {
	for len(p) != 0 {
		if c.remaining == 0 {
			n := copy(c.header[c.have:], p)
			c.have += n
			p = p[n:]
			if c.have != len(c.header) {
				return
			}
			c.have = 0
			c.remaining = binary.BigEndian.Uint32(c.header[1:])
			c.size = 0
			// WireGuard transport (type 4, little endian) has a 16-byte
			// header and 16-byte tag even on an empty keepalive.
			const emptyTransport = 16 + 16
			if derp.FrameType(c.header[0]) == derp.FrameRecvPacket && c.remaining > derp.KeyLen+emptyTransport && c.remaining <= derp.KeyLen+derp.MaxPacketSize {
				c.size = c.remaining - derp.KeyLen
			}
		}
		n := min(uint64(c.remaining), uint64(len(p)))
		if c.size != 0 && c.have < len(c.prefix) {
			c.have += copy(c.prefix[c.have:], p[:n])
		}
		p = p[n:]
		c.remaining -= uint32(n)
		if c.remaining == 0 {
			c.have = 0
			if c.size != 0 && binary.LittleEndian.Uint32(c.prefix[derp.KeyLen:]) == 4 && !c.target.IsZero() && c.onForward != nil {
				source := key.NodePublicFromRaw32(mem.B(c.prefix[:derp.KeyLen]))
				c.onForward(source, c.target, c.size)
			}
		}
	}
}
