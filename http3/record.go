package http3

import (
	"cmp"
	"io"
	"slices"
	"sync"

	"github.com/pagpeter/quic-go"
)

// ReceivedUniStream is a unidirectional stream opened by the peer.
type ReceivedUniStream struct {
	StreamID quic.StreamID
	Type     StreamType
}

// maxRecordedControlStream is how much of the peer's control stream is kept.
const maxRecordedControlStream = 4 << 10

// peerRecorder keeps the unidirectional streams the peer opened and the start
// of its control stream, for fingerprinting.
type peerRecorder struct {
	mx            sync.Mutex
	uniStreams    []ReceivedUniStream
	controlStream []byte
}

func (r *peerRecorder) uniStream(id quic.StreamID, typ uint64) {
	r.mx.Lock()
	defer r.mx.Unlock()
	r.uniStreams = append(r.uniStreams, ReceivedUniStream{StreamID: id, Type: StreamType(typ)})
}

func (r *peerRecorder) recordControlStream(str io.Reader) io.Reader {
	return controlStreamReader{str, r}
}

type controlStreamReader struct {
	r   io.Reader
	rec *peerRecorder
}

func (r controlStreamReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	r.rec.mx.Lock()
	if room := maxRecordedControlStream - len(r.rec.controlStream); room > 0 {
		r.rec.controlStream = append(r.rec.controlStream, b[:min(n, room)]...)
	}
	r.rec.mx.Unlock()
	return n, err
}

// UnidirectionalStreams returns the unidirectional streams the peer opened
// so far whose type has been read, by stream ID.
func (w *responseWriter) UnidirectionalStreams() []ReceivedUniStream {
	r := &w.conn.recorder
	r.mx.Lock()
	defer r.mx.Unlock()
	streams := slices.Clone(r.uniStreams)
	slices.SortFunc(streams, func(a, b ReceivedUniStream) int { return cmp.Compare(a.StreamID, b.StreamID) })
	return streams
}

// ControlStreamData returns the frames received on the peer's control stream
// so far, without the stream type, up to 4 KiB.
func (w *responseWriter) ControlStreamData() []byte {
	r := &w.conn.recorder
	r.mx.Lock()
	defer r.mx.Unlock()
	return slices.Clone(r.controlStream)
}
