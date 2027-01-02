package hub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/AgentsHarness/capri-hub/wire"
	capri "github.com/AgentsHarness/capri-hub/wire/session"
)

// ── request relay ─────────────────────────────────────────────────────

// DispatchOptions carries the relay envelope that is not part of the HTTP
// shape. IdemKey/IdemScope let the host execute the same logical write at
// most once across browser retries and reconnects; empty means no key.
type DispatchOptions struct {
	IdemKey   string
	IdemScope string
}

// Dispatch relays a browser request with no idempotency key.
func (h *Hub) Dispatch(ctx context.Context, hostID, method, path string, body json.RawMessage) (RelayResponse, error) {
	return h.DispatchOpts(ctx, hostID, method, path, body, DispatchOptions{})
}

// Only the repeatable reads used when switching hosts may double as the
// liveness check. Loading a session, for example, can start an agent.
func switchRead(method, path string) bool {
	switch method {
	case http.MethodGet:
		return path == capri.StatusPath || path == capri.RuntimesPath
	case http.MethodPost:
		return path == capri.ListPath || path == capri.RecentPath || path == capri.WorkspacesPath
	}
	return false
}

// DispatchOpts relays a browser request to a host and waits for its answer.
//
// ctx is the BROWSER's request context. When it is cancelled (tab closed,
// navigation, mobile network drop) the wait is abandoned and the pending
// slot freed immediately. Without that, an abandoned request pinned a
// goroutine, a pending map entry and a 45-minute timer (RelayTimeout) for
// the full timeout — a flaky client retrying prompts accumulates them until
// the hub runs out of room. Cancelling the WAIT deliberately does NOT
// cancel the host-side work: the prompt keeps running on the agent (that is
// the point of the server-authoritative design) and its output still
// reaches browsers over the event stream.
//
// Delivery is the session's problem: the frame is logged and retransmitted
// until the host's cumulative ack covers it. The request stays pending until
// the host answers, the epoch changes, the detach grace expires, or
// RelayTimeout fires. Writes never use an ack deadline. On a quiet link,
// switch reads use the reliable delivery ack in place of a separate probe.
func (h *Hub) DispatchOpts(ctx context.Context, hostID, method, path string, body json.RawMessage, opts DispatchOptions) (resp RelayResponse, err error) {
	start := time.Now()
	reqID := fmt.Sprintf("%d", h.nextReq.Add(1))
	h.relayStats.begin()
	logPath, _, _ := strings.Cut(path, "?")
	trace := relayLog{host: logValue(hostID), method: logValue(method), path: logValue(logPath), stage: "validate"}
	log.Printf("[relay] req=%s boot=%d host=%s begin method=%s path=%s body=%dB", reqID, h.hubBoot, trace.host, trace.method, trace.path, len(body))
	defer func() {
		duration := time.Since(start)
		h.relayStats.end(duration, err)
		trace.end(h.hubBoot, reqID, body, resp, err, duration)
		if err == nil && method == http.MethodPost && logPath == capri.PromptPath && resp.Status >= 200 && resp.Status < 400 {
			h.noteRelayedPrompt(hostID, body)
		}
	}()

	// A scope without a key would key the host's store by the empty string,
	// and an out-of-envelope key/scope cannot be encoded into a request frame.
	// Reject both before any host work rather than surfacing a 503 from the
	// frame encoder.
	if opts.IdemKey == "" {
		if opts.IdemScope != "" {
			return RelayResponse{}, &RelayError{Status: 400, Message: "invalid_idempotency_key"}
		}
	} else if err := wire.ValidateIdemKey(opts.IdemKey); err != nil {
		return RelayResponse{}, &RelayError{Status: 400, Message: "invalid_idempotency_key"}
	} else if err := wire.ValidateIdemScope(opts.IdemScope); err != nil {
		return RelayResponse{}, &RelayError{Status: 400, Message: "invalid_idempotency_scope"}
	}

	trace.stage = "lookup"
	h.mu.Lock()
	hs := h.hosts[hostID]
	if hs == nil {
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 404, Message: ErrHostUnknown.Error()}
	}
	trace.info = hs.info
	trace.epoch = hs.epoch.Load()
	trace.inflight = len(h.pending[hostID])
	sess := hs.session
	if sess == nil {
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 503, Code: "not_delivered", Message: fmt.Sprintf("host %s 当前离线", hostID)}
	}
	// Each in-flight request can buffer up to a full 28MB answer chunked
	// across frames, so an unbounded pending table is an unbounded memory
	// commitment per host. Refuse new work with 429 instead of queueing it:
	// the browser sees a retryable error, existing requests keep running.
	if len(h.pending[hostID]) >= maxPendingRelayPerHost {
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 429, Code: "not_delivered", Message: "host 在途中继请求过多"}
	}
	h.mu.Unlock()

	// Fast liveness preflight. "Online" only means a transport object exists;
	// a half-open link would otherwise swallow the request frame and leave the
	// browser waiting for RelayTimeout. A session that just received a frame
	// is trusted; a silent one must answer a probe before a prompt (which is
	// not cancellable once it starts) is sent.
	quiet := !sess.healthy(relayHealthWindow)
	checkReadAck := quiet && opts.IdemKey == "" && switchRead(method, path)
	if quiet && !checkReadAck {
		trace.stage = "probe"
		probeStart := time.Now()
		probeErr := sess.probe(ctx, relayProbeTimeout)
		trace.probeTime = time.Since(probeStart)
		if probeErr != nil {
			trace.cause = probeErr
			if ctx.Err() != nil {
				return RelayResponse{}, &RelayError{Status: 499, Message: "客户端已取消"}
			}
			return RelayResponse{}, &RelayError{Status: 503, Code: "not_delivered", Message: "host 正在重连"}
		}
	}

	// The probe may have taken a while: re-check that the same session is
	// still attached and that the pending table still has room.
	trace.stage = "dispatch"
	h.mu.Lock()
	hs = h.hosts[hostID]
	if hs == nil {
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 404, Message: ErrHostUnknown.Error()}
	}
	if hs.session != sess {
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 503, Code: "not_delivered", Message: fmt.Sprintf("host %s 当前离线", hostID)}
	}
	if len(h.pending[hostID]) >= maxPendingRelayPerHost {
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 429, Code: "not_delivered", Message: "host 在途中继请求过多"}
	}
	if ctx.Err() != nil {
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 499, Code: "not_delivered", Message: "客户端已取消"}
	}
	// Publish the pending entry and its sequence as one operation with
	// respect to handover, cancellation and response processing.
	seq, err := sess.dispatch(reqID, method, path, body, opts)
	if err != nil {
		trace.cause = err
		h.mu.Unlock()
		return RelayResponse{}, &RelayError{Status: 503, Code: "not_delivered", Message: fmt.Sprintf("host %s 已断开", hostID)}
	}
	pr := &pendingReq{
		seq:  seq,
		resp: make(chan RelayResponse, 1),
		done: make(chan struct{}),
	}
	if h.pending[hostID] == nil {
		h.pending[hostID] = make(map[string]*pendingReq)
	}
	h.pending[hostID][reqID] = pr
	h.mu.Unlock()

	trace.stage = "wait"
	timer := time.NewTimer(RelayTimeout)
	defer timer.Stop()
	var ackDeadline <-chan time.Time
	if checkReadAck {
		// The read is already in flight. Give its ack the full link
		// liveness window, plus the host's delayed-ack interval.
		ackTimer := time.NewTimer(probeTimeout + wire.AckDelay)
		defer ackTimer.Stop()
		ackDeadline = ackTimer.C
	}
	// A response that already arrived must win over a concurrently firing
	// timeout: select would otherwise pick the timer branch at random and drop
	// an answer that is already here.
	select {
	case resp := <-pr.resp:
		return resp, nil
	default:
	}
	for {
		select {
		case resp := <-pr.resp:
			return resp, nil
		case <-pr.done:
			return RelayResponse{}, &RelayError{Status: 503, Code: "unknown", Message: fmt.Sprintf("host %s 已断开", hostID)}
		case <-ackDeadline:
			ackDeadline = nil
			// An ack or a response chunk proves delivery even when the
			// handler needs longer. Check and retire under the same lock
			// as handleFrame and resolvePendingLocked so a ready reply wins.
			h.mu.Lock()
			if h.pending[hostID][reqID] == pr && !pr.received && sess.proto.downAcked() < seq {
				h.dropPendingLocked(hostID, reqID)
				h.mu.Unlock()
				trace.stage = "ack"
				return RelayResponse{}, &RelayError{Status: 503, Code: "unknown", Message: "host 正在重连"}
			}
			h.mu.Unlock()
		case <-ctx.Done():
			// Browser gone: stop waiting and release the pending slot. The host
			// keeps executing; its late respond simply finds no pending entry.
			h.dropPending(hostID, reqID)
			return RelayResponse{}, &RelayError{Status: 499, Code: "unknown", Message: "客户端已取消"}
		case <-timer.C:
			h.dropPending(hostID, reqID)
			select {
			case resp := <-pr.resp:
				return resp, nil
			default:
				return RelayResponse{}, &RelayError{Status: 504, Code: "unknown", Message: "中继超时"}
			}
		}
	}
}

func (h *Hub) dropPending(hostID, reqID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dropPendingLocked(hostID, reqID)
}

func (h *Hub) dropPendingLocked(hostID, reqID string) {
	pr := h.takePendingLocked(hostID, reqID)
	if pr != nil {
		h.addAbortTombstoneLocked(hostID, reqID)
		pr.parked = nil
	}
}

// takePendingLocked removes one pending request and reports it, or nil when
// the host/reqId is unknown (a late or duplicate respond). Callers hold h.mu.
func (h *Hub) takePendingLocked(hostID, reqID string) *pendingReq {
	m := h.pending[hostID]
	if m == nil {
		return nil
	}
	pr, ok := m[reqID]
	if !ok {
		return nil
	}
	if hs := h.hosts[hostID]; hs != nil && hs.proto != nil && pr.seq != 0 {
		hs.proto.skipRequest(pr.seq, reqID)
	}
	delete(m, reqID)
	if len(m) == 0 {
		delete(h.pending, hostID)
	}
	return pr
}

// relayAcks returns the hub's per-request acknowledgement table for hostID:
// every pending request with its highest contiguous chunk, every recently
// resolved request marked done, and every aborted request marked abort. It is
// carried by hello_ack. Ordinary heartbeats send only changes since the last write.
func (h *Hub) relayAcks(hostID string) []wire.RelayAck {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.relayAcksLocked(hostID)
}

// relayAcksLocked is relayAcks with the caller holding h.mu.
func (h *Hub) relayAcksLocked(hostID string) []wire.RelayAck {
	now := time.Now()
	pend := h.pending[hostID]
	out := make([]wire.RelayAck, 0, len(pend))
	for reqID, pr := range pend {
		out = append(out, wire.RelayAck{ReqID: reqID, Chunk: pr.nextChunk})
	}
	for reqID, ts := range h.relayTombstones[hostID] {
		if now.Sub(ts.at) > relayTombstoneTTL {
			delete(h.relayTombstones[hostID], reqID)
			continue
		}
		if _, live := pend[reqID]; live {
			continue
		}
		out = append(out, ts.ack)
	}
	if len(h.relayTombstones[hostID]) == 0 {
		delete(h.relayTombstones, hostID)
	}
	// Stable order: the host matches by reqId, but a deterministic frame is
	// easier to assert in tests and to diff in logs.
	sort.Slice(out, func(i, j int) bool { return out[i].ReqID < out[j].ReqID })
	return out
}

// Coalesce changes by request until the writer takes them. A failed write
// ends this link; the next handshake reconciles the full table.
func (h *Hub) queueRelayAckLocked(hostID string, ack wire.RelayAck) {
	hs := h.hosts[hostID]
	if hs == nil || hs.session == nil {
		return
	}
	s := hs.session
	if s.relayChanges == nil {
		s.relayChanges = make(map[string]wire.RelayAck)
	}
	s.relayChanges[ack.ReqID] = ack
	if len(s.relayChanges) > maxRelayTombstonesPerHost+maxPendingRelayPerHost {
		s.requestStop(wire.CloseOverflow)
		return
	}
	if w := s.writer.Load(); w != nil {
		w.postHeartbeat()
	}
}

// Requests use decimal uint64 IDs. Even with maximum counters, 128 entries
// fit comfortably in a single transport unit between two request fragments.
const heartbeatAckBatch = 128

func (s *session) takeRelayChanges() (acks []wire.RelayAck, more bool) {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	for id, ack := range s.relayChanges {
		acks = append(acks, ack)
		delete(s.relayChanges, id)
		if len(acks) == heartbeatAckBatch {
			break
		}
	}
	return acks, len(s.relayChanges) > 0
}

// addRelayTombstoneLocked records how one request ended. Bounded by count
// (oldest evicted) so a long-running hub with many short relay calls cannot
// grow the ack table without limit. Callers hold h.mu.
func (h *Hub) addRelayTombstoneLocked(hostID string, ack wire.RelayAck) {
	if ack.ReqID == "" {
		return
	}
	m := h.relayTombstones[hostID]
	if m == nil {
		m = make(map[string]relayTombstone)
		h.relayTombstones[hostID] = m
	}
	m[ack.ReqID] = relayTombstone{ack: ack, at: time.Now()}
	h.queueRelayAckLocked(hostID, ack)
	if len(m) <= maxRelayTombstonesPerHost {
		return
	}
	oldestID := ""
	var oldest time.Time
	for id, ts := range m {
		if oldestID == "" || ts.at.Before(oldest) {
			oldestID, oldest = id, ts.at
		}
	}
	delete(m, oldestID)
}

// addAbortTombstoneLocked tells the host to drop an answer. A request that
// already completed keeps its done tombstone: a late duplicate chunk must not
// turn a delivered answer into an aborted one.
func (h *Hub) addAbortTombstoneLocked(hostID, reqID string) {
	if m := h.relayTombstones[hostID]; m != nil {
		if ts, ok := m[reqID]; ok && ts.ack.Done {
			h.queueRelayAckLocked(hostID, ts.ack)
			return
		}
	}
	h.addRelayTombstoneLocked(hostID, wire.RelayAck{ReqID: reqID, Abort: true})
}

func (h *Hub) addDoneTombstoneLocked(hostID, reqID string, chunk uint64) {
	h.addRelayTombstoneLocked(hostID, wire.RelayAck{ReqID: reqID, Chunk: chunk, Done: true})
}

// resolvePendingLocked delivers a completed answer, removes the pending entry
// and records the done tombstone, all under one h.mu so a reconnecting host
// sees exactly one terminal state. Callers hold h.mu.
func (h *Hub) resolvePendingLocked(hostID, reqID string, pr *pendingReq, resp RelayResponse, finalChunk uint64) {
	if pr == nil || h.pending[hostID][reqID] != pr {
		return
	}
	h.takePendingLocked(hostID, reqID)
	pr.parked = nil
	h.addDoneTombstoneLocked(hostID, reqID, finalChunk)
	pr.resp <- resp
}

// hostParkedLocked returns the out-of-order chunk count and byte weight parked
// across every pending request for hostID.
func (h *Hub) hostParkedLocked(hostID string) (chunks, bytes int) {
	for _, pr := range h.pending[hostID] {
		chunks += len(pr.parked)
		bytes += pr.parkedBytes
	}
	return chunks, bytes
}

// acceptRespond applies one respond frame in the relay plane's per-request
// chunk order. It returns known=false for a reqId with no pending entry
// (recorded as an abort tombstone so the host drops its answer) and
// notify=true when the per-request ack advanced or the request reached a
// terminal state, so the session can push a fresh hb immediately.
//
// Out-of-order chunks are parked (bounded per host); a gap that overflows the
// bounds fails only that request with 502 + abort, never the session.
func (h *Hub) acceptRespond(hostID string, f wire.Frame) (known, notify bool) {
	h.mu.Lock()
	pr := h.pending[hostID][f.ReqID]
	if pr == nil {
		h.lateRelayChunks.Add(1)
		h.addAbortTombstoneLocked(hostID, f.ReqID)
		h.mu.Unlock()
		return false, false
	}
	pr.received = true // proof of delivery, even while decoding the first chunk
	h.mu.Unlock()

	// Same-epoch handover can overlap two readers. Serialize only those
	// working on this request, and let cancellations proceed independently.
	pr.responseMu.Lock()
	defer pr.responseMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending[hostID][f.ReqID] != pr {
		return false, false
	}
	if f.ChunkSeq == 0 {
		// Respond and RespondChunk use implicit order. Wire frames always
		// have a nonzero ChunkSeq, enforced by wire.Decode.
		f.ChunkSeq = pr.nextChunk + 1
	}
	if f.ChunkSeq <= pr.nextChunk {
		// Repair a lost response acknowledgement.
		h.queueRelayAckLocked(hostID, wire.RelayAck{ReqID: f.ReqID, Chunk: pr.nextChunk})
		return true, false
	}
	if f.ChunkSeq > pr.nextChunk+1 {
		if _, dup := pr.parked[f.ChunkSeq]; dup {
			return true, false
		}
		weight := len(f.Chunk) + len(f.Body)
		chunks, bytes := h.hostParkedLocked(hostID)
		if chunks+1 > maxParkedRelayChunksPerHost || bytes+weight > maxParkedRelayBytesPerHost {
			log.Printf("[capri-hub] host %s req %s: out-of-order relay chunks over budget (chunk %d, %d parked, %d bytes), failing this request only",
				hostID, f.ReqID, f.ChunkSeq, chunks, bytes)
			h.failRelayRequestLocked(hostID, f.ReqID, "中继响应乱序分块过多")
			return true, true
		}
		if pr.parked == nil {
			pr.parked = make(map[uint64]wire.Frame)
		}
		pr.parked[f.ChunkSeq] = f
		pr.parkedBytes += weight
		return true, false
	}

	if f.ChunkSeq == 1 {
		pr.chunkStatus = f.RespondStatus()
		if !f.More && f.Encoding == "" && f.Chunk == "" {
			// A single raw body needs neither a copy nor JSON re-validation.
			resp := RelayResponse{Status: pr.chunkStatus, Body: f.Body}
			h.resolvePendingLocked(hostID, f.ReqID, pr, resp, f.ChunkSeq)
			return true, true
		}
	}

	for {
		// Decoding, growing the buffer and validating up to 28 MiB must
		// not block other hosts. Publish only a fully applied chunk, and
		// only if cancellation or a new epoch didn't retire it.
		h.mu.Unlock()
		body, err := appendRelayChunk(pr.chunks, f)
		h.mu.Lock()
		if h.pending[hostID][f.ReqID] != pr {
			return true, false
		}
		if err != nil {
			log.Printf("[capri-hub] host %s req %s: %v", hostID, f.ReqID, err)
			h.failRelayRequestLocked(hostID, f.ReqID, err.Error())
			return true, true
		}
		pr.nextChunk = f.ChunkSeq
		if !f.More {
			resp := RelayResponse{Status: pr.chunkStatus, Body: body}
			h.resolvePendingLocked(hostID, f.ReqID, pr, resp, f.ChunkSeq)
			return true, true
		}
		pr.chunks = body
		h.queueRelayAckLocked(hostID, wire.RelayAck{ReqID: f.ReqID, Chunk: pr.nextChunk})
		next, ok := pr.parked[pr.nextChunk+1]
		if !ok {
			return true, true
		}
		pr.parkedBytes -= len(next.Chunk) + len(next.Body)
		delete(pr.parked, pr.nextChunk+1)
		f = next
	}
}

// appendRelayChunk decodes directly into the assembled response. Grow
// geometrically up to the body cap to avoid repeatedly copying a multi-MiB
// prefix when the host sends a long run of 256 KiB chunks.
func appendRelayChunk(body []byte, f wire.Frame) ([]byte, error) {
	encoded := f.Chunk != "" || f.Encoding != ""
	size := len(f.Body)
	if encoded {
		if f.Encoding != "base64" {
			return nil, fmt.Errorf("中继响应分块编码不受支持: %q", f.Encoding)
		}
		// AppendDecode ignores CR/LF. Only strip them when the upper bound
		// would otherwise reject a valid frame at the size limit.
		if base64.RawStdEncoding.DecodedLen(len(f.Chunk)) > maxChunkedRelayBody-len(body) {
			f.Chunk = strings.ReplaceAll(f.Chunk, "\r", "")
			f.Chunk = strings.ReplaceAll(f.Chunk, "\n", "")
		}
		size = base64.RawStdEncoding.DecodedLen(len(strings.TrimRight(f.Chunk, "=")))
	}
	if size > maxChunkedRelayBody-len(body) {
		return nil, fmt.Errorf("中继响应超过 %dMB 上限", maxChunkedRelayBody>>20)
	}
	if needed := len(body) + size; needed > cap(body) {
		capacity := min(maxChunkedRelayBody, max(needed, 2*cap(body)))
		grown := make([]byte, len(body), capacity)
		copy(grown, body)
		body = grown
	}
	if encoded {
		var err error
		body, err = base64.StdEncoding.AppendDecode(body, []byte(f.Chunk))
		if err != nil {
			return nil, errors.New("中继响应分块无法解码")
		}
	} else {
		body = append(body, f.Body...)
	}
	if !f.More && !json.Valid(body) {
		return nil, errors.New("拼接后的中继响应不是合法 JSON")
	}
	return body, nil
}

// failRelayRequestLocked drops one pending request and answers it with a 502
// JSON error. Unlike failPendingLocked it does not touch the host's other
// requests or the session: one oversized or malformed answer must not fail
// everything else in flight. The abort tombstone tells the host to stop
// sending chunks for it. Callers hold h.mu.
func (h *Hub) failRelayRequestLocked(hostID, reqID, reason string) {
	pr := h.takePendingLocked(hostID, reqID)
	if pr == nil {
		return
	}
	h.addAbortTombstoneLocked(hostID, reqID)
	pr.chunks = nil
	pr.parked = nil
	body, _ := json.Marshal(map[string]any{"ok": false, "error": reason, "code": "unknown"})
	pr.resp <- RelayResponse{Status: 502, Body: body}
}

// maxChunkedRelayBody caps the assembled size of a chunked relay response.
// The host already refuses to relay a local body over its own 28MB ceiling,
// so anything larger here is a broken or hostile chunk stream; dropping the
// request keeps hub memory bounded instead of buffering without limit. A var
// so tests can shrink it.
var maxChunkedRelayBody = 28 << 20

// Respond resolves a relayed request with a complete answer. It is the
// in-process API used by tests and embedders; the wire path goes through
// acceptRespond with the frame's real ChunkSeq.
func (h *Hub) Respond(hostID, reqID string, resp RelayResponse) bool {
	f := wire.Frame{V: wire.ProtocolVersion, Type: wire.TypeRespond, ReqID: reqID}
	f.SetRespondStatus(resp.Status)
	if len(resp.Body) > 0 {
		f.Body = resp.Body
	}
	known, _ := h.acceptRespond(hostID, f)
	return known
}

// RespondChunk feeds one chunk of a chunked relay response. It returns true
// when the chunk belonged to a pending request — including the case where it
// failed that request — and false for an unknown reqId, which is logged,
// counted and tombstoned: a chunk can legitimately arrive after the browser
// gave up and the pending entry was dropped.
//
// The assembled bytes are handed to the waiting relay caller as a normal
// RelayResponse, so the browser and FE never see the split.
func (h *Hub) RespondChunk(hostID, reqID string, status int, encoding, chunk string, more bool) bool {
	f := wire.Frame{
		V: wire.ProtocolVersion, Type: wire.TypeRespond,
		ReqID: reqID, Encoding: encoding, Chunk: chunk, More: more,
	}
	f.SetRespondStatus(status)
	known, _ := h.acceptRespond(hostID, f)
	return known
}
