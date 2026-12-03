package self_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/pagpeter/quic-go"
	"github.com/pagpeter/quic-go/http3"

	"github.com/stretchr/testify/require"
)

type quicConnKey struct{}

// peerRecordings is what an HTTP/3 handler's ResponseWriter offers about the
// client's streams.
type peerRecordings interface {
	ReceivedSettings() <-chan struct{}
	UnidirectionalStreams() []http3.ReceivedUniStream
	ControlStreamData() []byte
}

func TestHTTPRecordsWhatTheClientSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type recorded struct {
			state       quic.ConnectionState
			packets     []quic.ReceivedPacketInfo
			uniStreams  []http3.ReceivedUniStream
			control     []byte
			headerBlock []byte
		}
		result := make(chan recorded, 1)
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			rec := w.(peerRecordings)
			<-rec.ReceivedSettings()
			conn := r.Context().Value(quicConnKey{}).(*quic.Conn)
			block, _ := r.Context().Value(http3.RawHeaderBlockContextKey).([]byte)
			result <- recorded{
				state:       conn.ConnectionState(),
				packets:     conn.ReceivedPackets(),
				uniStreams:  rec.UnidirectionalStreams(),
				control:     rec.ControlStreamData(),
				headerBlock: block,
			}
		})
		n := newTestNetwork(t)
		port := startHTTPServer(t, n.NewConn(), mux, func(s *http3.Server) {
			s.QUICConfig = getQuicConfig(&quic.Config{RecordReceivedPackets: 32})
			s.ConnContext = func(ctx context.Context, c *quic.Conn) context.Context {
				return context.WithValue(ctx, quicConnKey{}, c)
			}
		})

		resp, err := newHTTP3Client(t, n).Get(fmt.Sprintf("https://localhost:%d/", port))
		require.NoError(t, err)
		resp.Body.Close()
		r := <-result

		require.NotEmpty(t, r.state.ClientHello)
		require.EqualValues(t, 0x01, r.state.ClientHello[0], "ClientHello handshake message")

		require.NotEmpty(t, r.packets)
		first := r.packets[0]
		require.Equal(t, "Initial", first.Type)
		require.Equal(t, quic.Version1, first.Version)
		require.Zero(t, first.PacketNumber)
		require.Zero(t, first.TokenLen)
		require.GreaterOrEqual(t, first.DestConnIDLen, 8)
		require.GreaterOrEqual(t, first.DatagramSize, 1200)
		require.Zero(t, first.DatagramIndex)
		require.Zero(t, first.Time)
		require.EqualValues(t, 0xc0, first.FirstByte&0xf0, "long header, fixed bit, Initial type")
		require.EqualValues(t, 0x06, first.Payload[0], "CRYPTO frame")

		var oneRTT bool
		for _, p := range r.packets {
			if p.Type == "1-RTT" {
				oneRTT = true
				require.Zero(t, p.FirstByte&0x80, "short header")
				require.NotEmpty(t, p.Payload)
			}
		}
		require.True(t, oneRTT)

		require.NotEmpty(t, r.uniStreams)
		require.Equal(t, http3.ReceivedUniStream{StreamID: 2, Type: 0}, r.uniStreams[0], "control stream")
		require.EqualValues(t, 0x04, r.control[0], "SETTINGS frame")
		require.Equal(t, []byte{0, 0}, r.headerBlock[:2], "no dynamic table references")
	})
}
