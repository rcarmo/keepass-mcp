package umcp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type sseStoredEvent struct {
	sequence  int64
	createdAt time.Time
	encoded   []byte
}

// SSEEventStore is a bounded replay buffer for one Streamable HTTP session's GET stream,
// modeled directly after rcarmo/umcp's SSEEventStore.
type SSEEventStore struct {
	StreamID       string
	MaxEvents      int
	MaxBytes       int
	TTL            time.Duration
	events         []sseStoredEvent
	totalBytes     int
	nextSeq        int64
	droppedThrough int64
}

// NewSSEEventStore creates a bounded replay buffer with a random stream identifier.
func NewSSEEventStore(maxEvents, maxBytes int, ttl time.Duration) *SSEEventStore {
	if maxEvents <= 0 || maxBytes <= 0 || ttl <= 0 {
		return nil
	}
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	return &SSEEventStore{
		StreamID:  hex.EncodeToString(raw),
		MaxEvents: maxEvents,
		MaxBytes:  maxBytes,
		TTL:       ttl,
		nextSeq:   1,
	}
}

// LastEventID returns the most recent <stream>.<sequence> identifier.
func (s *SSEEventStore) LastEventID() string {
	return fmt.Sprintf("%s.%d", s.StreamID, s.nextSeq-1)
}

// PrimingEvent returns the empty-data SSE event sent on 2025-11-25 streams so clients can resume immediately.
func (s *SSEEventStore) PrimingEvent(retryMs int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "id: %s\n", s.LastEventID())
	if retryMs > 0 {
		fmt.Fprintf(&b, "retry: %d\n", retryMs)
	}
	b.WriteString("data: \n\n")
	return []byte(b.String())
}

// Append stores a JSON-RPC payload and returns the wire-formatted SSE event bytes.
func (s *SSEEventStore) Append(payloadText string, now time.Time) []byte {
	seq := s.nextSeq
	s.nextSeq++
	encoded := []byte(fmt.Sprintf("id: %s.%d\nevent: message\ndata: %s\n\n", s.StreamID, seq, payloadText))
	s.events = append(s.events, sseStoredEvent{
		sequence:  seq,
		createdAt: now,
		encoded:   encoded,
	})
	s.totalBytes += len(encoded)
	s.trim(now)
	return encoded
}

// ReplayAfter returns retained events strictly after lastEventID.
// If lastEventID does not belong to this stream, matched is false.
func (s *SSEEventStore) ReplayAfter(lastEventID string, now time.Time) (replayed [][]byte, lost bool, matched bool) {
	trimmed := strings.TrimSpace(lastEventID)
	idx := strings.LastIndex(trimmed, ".")
	if idx <= 0 || idx == len(trimmed)-1 {
		return nil, false, false
	}
	streamID := trimmed[:idx]
	seqStr := trimmed[idx+1:]
	if streamID != s.StreamID {
		return nil, false, false
	}
	seq, err := strconv.ParseInt(seqStr, 10, 64)
	if err != nil || seq < 0 || seq >= s.nextSeq {
		return nil, false, false
	}
	s.trim(now)
	lost = seq < s.droppedThrough
	for _, ev := range s.events {
		if ev.sequence > seq {
			replayed = append(replayed, ev.encoded)
		}
	}
	return replayed, lost, true
}

func (s *SSEEventStore) dropOldest() {
	if len(s.events) == 0 {
		return
	}
	oldest := s.events[0]
	s.events = s.events[1:]
	s.totalBytes -= len(oldest.encoded)
	s.droppedThrough = oldest.sequence
}

func (s *SSEEventStore) trim(now time.Time) {
	for len(s.events) > 0 && (len(s.events) > s.MaxEvents || s.totalBytes > s.MaxBytes) {
		s.dropOldest()
	}
	cutoff := now.Add(-s.TTL)
	for len(s.events) > 0 && s.events[0].createdAt.Before(cutoff) {
		s.dropOldest()
	}
}
