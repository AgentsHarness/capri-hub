package hub

import (
	"bytes"
	"compress/flate"
	"errors"
	"io"
	"log"
	"sync"
	"sync/atomic"

	"github.com/AgentsHarness/capri-hub/wire"
)

const (
	// minDownCompressSize is the flate floor: below it the stream header
	// costs more than the compression saves.
	minDownCompressSize = 256
)

var errWriterStopped = errors.New("hub: writer stopped")

// writer owns every socket write for one session. The session loop appends
// reliable frames to the down log and posts control frames to a latest-wins
// slot; this goroutine is the only one that calls Transport.Send /
// SendFragment, so a wedged peer blocks output instead of the loop.
//
// written is how far the log has been handed to this transport and is advanced
// only after a complete logical frame was written.
type writer struct {
	s       *session
	tr      Transport
	deflate bool

	wake       chan struct{}
	audienceMu sync.Mutex
	audience   []byte
	progress   chan struct{}
	busy       atomic.Bool

	// controlQ is a small FIFO of control frames. Plain heartbeats coalesce
	// with the previous one (only the newest snapshot matters), while a
	// probe/probeAck is never dropped: its sender is waiting for a specific
	// reply, and losing it would fail a live link or a healthy peer's probe.
	controlMu sync.Mutex
	controlQ  [][]byte
	heartbeat bool

	written atomic.Uint64
	frameID uint32 // owned by the writer goroutine
}

func newWriter(s *session, tr Transport, deflate bool) *writer {
	w := &writer{
		s:        s,
		tr:       tr,
		deflate:  deflate,
		wake:     make(chan struct{}, 1),
		progress: make(chan struct{}, 1),
	}
	w.written.Store(s.proto.downAcked())
	return w
}

func (w *writer) start() { go w.run() }

func (w *writer) Busy() bool { return w.busy.Load() }

// kick wakes the writer to pick up newly appended reliable frames.
func (w *writer) kick() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// postAudience parks the newest absolute audience snapshot. A snapshot already
// waiting is overwritten: audience is latest-wins state, so an older one has
// nothing the peer still needs.
func (w *writer) postAudience(payload []byte) {
	w.audienceMu.Lock()
	w.audience = payload
	w.audienceMu.Unlock()
	w.kick()
}

// takeAudience returns the pending snapshot, if any.
func (w *writer) takeAudience() ([]byte, bool) {
	w.audienceMu.Lock()
	defer w.audienceMu.Unlock()
	p := w.audience
	w.audience = nil
	return p, p != nil
}

func (w *writer) postHeartbeat() {
	w.controlMu.Lock()
	w.heartbeat = true
	w.controlMu.Unlock()
	w.kick()
}

// Probes carry individual nonces, so only ordinary heartbeats coalesce.
func (w *writer) postControl(payload []byte) {
	w.controlMu.Lock()
	if len(w.controlQ) >= 16 {
		w.controlMu.Unlock()
		w.s.requestStop(wire.CloseOverflow)
		return
	}
	w.controlQ = append(w.controlQ, payload)
	w.controlMu.Unlock()
	w.kick()
}

func (w *writer) controlLen() int {
	w.controlMu.Lock()
	defer w.controlMu.Unlock()
	n := len(w.controlQ)
	if w.heartbeat {
		n++
	}
	return n
}

func (w *writer) noteProgress() {
	select {
	case w.progress <- struct{}{}:
	default:
	}
}

func (w *writer) run() {
	defer w.busy.Store(false)
	for {
		if w.s.stopped() {
			return
		}
		// Control first: an hb must not sit behind a large reliable frame.
		if c, ok := w.takeControl(); ok {
			if err := w.writeControl(c); err != nil {
				w.fail(err)
				return
			}
			continue
		}
		if a, ok := w.takeAudience(); ok {
			if err := w.writeAudience(a); err != nil {
				w.fail(err)
				return
			}
			continue
		}
		if entry, ok := w.s.proto.nextEntry(w.written.Load()); ok {
			if err := w.writeReliable(entry); err != nil {
				w.fail(err)
				return
			}
			continue
		}
		select {
		case <-w.s.stop:
			return
		case <-w.wake:
		}
	}
}

func (w *writer) takeControl() ([]byte, bool) {
	w.controlMu.Lock()
	if len(w.controlQ) > 0 {
		c := w.controlQ[0]
		w.controlQ = w.controlQ[1:]
		w.controlMu.Unlock()
		return c, true
	}
	due := w.heartbeat
	w.heartbeat = false
	w.controlMu.Unlock()
	if !due {
		return nil, false
	}
	s := w.s
	f, err := wire.NewHeartbeat(s.proto.upAcked(), s.h.heartbeatStatus(s.hostID))
	if err != nil {
		s.requestStop(wire.CloseProtocol)
		return nil, false
	}
	acks, more := s.takeRelayChanges()
	f.RelayAcks = acks
	if more {
		w.postHeartbeat()
	}
	payload, err := wire.Encode(f)
	if err != nil || len(payload) > wire.UnitSize {
		s.requestStop(wire.CloseOverflow)
		return nil, false
	}
	return payload, true
}

func (w *writer) writeControl(payload []byte) error {
	w.busy.Store(true)
	defer w.busy.Store(false)
	return w.tr.Send(payload)
}

// writeAudience writes one absolute snapshot. It never enters the seq log and
// is not acknowledged, so there is nothing to arm or replay afterwards.
func (w *writer) writeAudience(payload []byte) error {
	w.busy.Store(true)
	defer w.busy.Store(false)
	return w.writeFrame(payload)
}

func (w *writer) writeReliable(e wire.Entry) error {
	if w.s.stopped() {
		return errWriterStopped
	}
	w.busy.Store(true)
	defer w.busy.Store(false)
	if err := w.writeFrame(e.Payload); err != nil {
		return err
	}
	w.written.Store(e.Seq)
	w.noteProgress()
	return nil
}

// writeFrame sends one logical frame: a small uncompressed frame as a single
// Send, anything larger (or compressed) as transport units. Control frames
// posted meanwhile are written between units, so a 28MB answer cannot hold a
// heartbeat hostage.
func (w *writer) writeFrame(payload []byte) error {
	out := payload
	compressed := false
	if w.deflate && len(payload) >= minDownCompressSize {
		if z := deflateFrame(payload); z != nil && len(z) < len(payload) {
			out, compressed = z, true
		}
	}
	if !compressed && len(out) <= wire.UnitSize {
		return w.tr.Send(out)
	}
	if err := w.interleaveControl(); err != nil {
		return err
	}
	units, err := wire.SplitFrame(out, compressed, w.nextFrameID(), wire.UnitSize)
	if err != nil {
		return err
	}
	for i, unit := range units {
		if i > 0 {
			if err := w.interleaveControl(); err != nil {
				return err
			}
		}
		if err := w.tr.SendFragment(unit); err != nil {
			return err
		}
	}
	return nil
}

// interleaveControl writes at most one pending control frame. Control frames
// are small and never compressed, so they take the whole-frame path.
func (w *writer) interleaveControl() error {
	c, ok := w.takeControl()
	if !ok {
		return nil
	}
	return w.tr.Send(c)
}

func (w *writer) nextFrameID() uint32 {
	w.frameID++
	return w.frameID
}

func (w *writer) fail(err error) {
	if errors.Is(err, errWriterStopped) {
		return
	}
	log.Printf("[capri-hub] host %s: downlink write: %v", w.s.hostID, err)
	w.s.requestStop(wire.CloseNormal)
}

// deflateFrame returns payload compressed with flate, or nil when compression
// failed. The pools keep a chunk storm from allocating a fresh writer and
// buffer per frame; a buffer that grew past a megabyte is not returned, so one
// giant frame does not pin its footprint for the session's lifetime.
func deflateFrame(payload []byte) []byte {
	buf := downFlateBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	fw := downFlateWriterPool.Get().(*flate.Writer)
	fw.Reset(buf)
	_, werr := fw.Write(payload)
	cerr := fw.Close()
	downFlateWriterPool.Put(fw)
	if werr != nil || cerr != nil {
		downFlateBufPool.Put(buf)
		return nil
	}
	out := append([]byte(nil), buf.Bytes()...)
	if buf.Cap() <= 1<<20 {
		downFlateBufPool.Put(buf)
	}
	return out
}

var (
	downFlateWriterPool = sync.Pool{
		New: func() any {
			fw, _ := flate.NewWriter(io.Discard, flate.BestSpeed)
			return fw
		},
	}
	downFlateBufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}
)
