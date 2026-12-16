package server

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"tailscale.com/derp"
	"tailscale.com/types/key"
)

func testFrame(typ derp.FrameType, payload []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{byte(typ)}, uint32(len(payload))), payload...)
}

type shortWriteConn struct {
	net.Conn
	limit int
}

func (c shortWriteConn) Write(p []byte) (int, error) {
	return min(len(p), c.limit), io.ErrClosedPipe
}

func TestDERPForwardFrames(t *testing.T) {
	src, dst := key.NewNode().Public(), key.NewNode().Public()
	hello := testFrame(derp.FrameClientInfo, dst.AppendTo(nil))
	packet := func(typ uint32, size int) []byte {
		data := make([]byte, size)
		binary.LittleEndian.PutUint32(data, typ)
		return testFrame(derp.FrameRecvPacket, append(src.AppendTo(nil), data...))
	}
	var sizes []uint32
	c := &observedConn{reader: bytes.NewReader(hello), onForward: func(source, target key.NodePublic, size uint32) {
		require.Equal(t, src, source)
		require.Equal(t, dst, target)
		sizes = append(sizes, size)
	}}
	c.observe(packet(4, 64)) // no target yet
	var buf [1]byte
	for _, b := range hello {
		n, err := c.Read(buf[:])
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Equal(t, b, buf[0])
	}
	require.Empty(t, sizes)
	stream := bytes.Join([][]byte{
		testFrame(derp.FrameKeepAlive, nil), testFrame(derp.FrameHealth, packet(4, 64)),
		packet(1, 148), packet(2, 92), packet(3, 64), packet(4, 32), packet(4, 16),
		packet(0x104, 64), packet(4, derp.MaxPacketSize+1),
		testFrame(derp.FrameRecvPacket, append(src.AppendTo(nil), append([]byte("TS💬"), make([]byte, 80)...)...)),
		packet(4, 1440), packet(4, 64),
	}, nil)
	for _, chunk := range []int{1, 4, 37, 4096, len(stream)} {
		sizes = nil
		for i := 0; i < len(stream); i += chunk {
			c.observe(stream[i:min(i+chunk, len(stream))])
		}
		require.Equal(t, []uint32{1440, 64}, sizes)
	}
	sizes = nil
	both := append(packet(4, 128), packet(4, 80)...)
	c.Conn = shortWriteConn{limit: len(both) - 1}
	n, err := c.Write(both)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Equal(t, len(both)-1, n)
	require.Equal(t, []uint32{128}, sizes)
}

func BenchmarkDERPForwardFrame(b *testing.B) {
	src, dst := key.NewNode().Public(), key.NewNode().Public()
	data := make([]byte, 1280)
	data[0] = 4
	frame := testFrame(derp.FrameRecvPacket, append(src.AppendTo(nil), data...))
	var total uint64
	c := observedConn{target: dst, onForward: func(_, _ key.NodePublic, size uint32) { total += uint64(size) }}
	b.ReportAllocs()
	for b.Loop() {
		c.observe(frame)
	}
	require.Equal(b, uint64(b.N)*1280, total)
}
