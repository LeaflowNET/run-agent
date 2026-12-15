package opencode

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"
)

const DefaultEventHubIdleGrace = 250 * time.Millisecond

var hubEventTypes = []string{
	"session.execution.started",
	"session.execution.succeeded",
	"session.execution.failed",
	"session.execution.interrupted",
	"session.text.delta",
	"session.text.ended",
	"session.step.failed",
	"permission.asked",
	"permission.replied",
	"form.created",
	"form.replied",
	"form.cancelled",
}

// HubEvent is a decoded, typed event dispatched from EventHub to a session listener.
type HubEvent struct {
	Type         string
	SessionID    string
	Delta        string
	Text         string
	Error        *SessionError
	PermReq      *PermissionRequest
	PermReplyID  string
	PermDecision string
	FormReq      *FormInfo
	FormReplyID  string
	Disconnect   error
}

// SessionListener receives events for a single OpenCode session ID.
// Implementations MUST be strictly non-blocking so one slow listener never stalls the shared SSE hub.
type SessionListener interface {
	OnOpenCodeEvent(ev HubEvent)
}

type hubConnectAttempt struct {
	done chan struct{}
	err  error
}

// EventHub multiplexes ONE loopback SSE connection to OpenCode's /api/event
// across all concurrently active sessions in O(1) by sessionID, and closes the stream
// after a short idle grace period when no sessions are attached (0 idle sockets/goroutines).
type EventHub struct {
	client        *Client
	logger        *slog.Logger
	idleGrace     time.Duration
	permReplyCb   func(sessionID, requestID, decision string)
	formSettledCb func(sessionID, formID, evType string)

	mu           sync.RWMutex
	closed       bool
	sessions     map[string]SessionListener
	connected    bool
	connecting   bool
	attempt      *hubConnectAttempt
	streamCancel context.CancelFunc
	streamGen    uint64
	idleTimer    *time.Timer
	wg           sync.WaitGroup
}

func NewEventHub(
	client *Client,
	idleGrace time.Duration,
	logger *slog.Logger,
	permReplyCb func(sessionID, requestID, decision string),
	formSettledCb func(sessionID, formID, evType string),
) *EventHub {
	if idleGrace <= 0 {
		idleGrace = DefaultEventHubIdleGrace
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &EventHub{
		client:        client,
		logger:        logger,
		idleGrace:     idleGrace,
		permReplyCb:   permReplyCb,
		formSettledCb: formSettledCb,
		sessions:      make(map[string]SessionListener),
	}
}

// Attach registers listener for sessionID and ensures the shared SSE stream is connected
// before returning so early session.text.delta frames are never missed.
func (h *EventHub) Attach(ctx context.Context, sessionID string, listener SessionListener) error {
	if h == nil || h.client == nil {
		return errors.New("opencode client unavailable")
	}
	if sessionID == "" || listener == nil {
		return errors.New("sessionID and listener are required")
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return errors.New("event hub closed")
	}
	if h.idleTimer != nil {
		h.idleTimer.Stop()
		h.idleTimer = nil
	}
	h.sessions[sessionID] = listener
	if h.connected {
		h.mu.Unlock()
		return nil
	}
	if !h.connecting {
		h.connecting = true
		h.streamGen++
		gen := h.streamGen
		attempt := &hubConnectAttempt{done: make(chan struct{})}
		h.attempt = attempt
		streamCtx, cancel := context.WithCancel(context.Background())
		h.streamCancel = cancel
		h.wg.Add(1)
		go h.runStream(streamCtx, gen, attempt)
	}
	attempt := h.attempt
	h.mu.Unlock()

	select {
	case <-attempt.done:
		h.mu.Lock()
		err := attempt.err
		if err == nil && (h.closed || !h.connected) {
			err = errors.New("event hub disconnected during attach")
		}
		if err != nil {
			if h.sessions[sessionID] == listener {
				delete(h.sessions, sessionID)
			}
		}
		h.mu.Unlock()
		return err
	case <-ctx.Done():
		h.Detach(sessionID, listener)
		return ctx.Err()
	}
}

// Detach removes listener for sessionID and schedules an idle stream shutdown when no sessions remain.
func (h *EventHub) Detach(sessionID string, listener SessionListener) {
	if h == nil || sessionID == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.sessions[sessionID]; ok && (listener == nil || cur == listener) {
		delete(h.sessions, sessionID)
	}
	if len(h.sessions) == 0 && (h.connected || h.connecting) && !h.closed && h.idleTimer == nil {
		gen := h.streamGen
		h.idleTimer = time.AfterFunc(h.idleGrace, func() {
			h.closeIfIdle(gen)
		})
	}
}

func (h *EventHub) closeIfIdle(gen uint64) {
	h.mu.Lock()
	h.idleTimer = nil
	if len(h.sessions) > 0 || h.streamGen != gen || h.closed {
		h.mu.Unlock()
		return
	}
	h.streamGen++
	cancel := h.streamCancel
	h.streamCancel = nil
	h.connected = false
	h.connecting = false
	h.attempt = nil
	h.mu.Unlock()

	if cancel != nil {
		cancel()
	}
}

// Close shuts down the shared SSE stream and waits for the reader goroutine to exit cleanly.
func (h *EventHub) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	h.streamGen++
	if h.idleTimer != nil {
		h.idleTimer.Stop()
		h.idleTimer = nil
	}
	cancel := h.streamCancel
	h.streamCancel = nil
	h.connected = false
	h.connecting = false
	h.attempt = nil
	clear(h.sessions)
	h.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	h.wg.Wait()
}

func (h *EventHub) runStream(streamCtx context.Context, gen uint64, attempt *hubConnectAttempt) {
	defer h.wg.Done()

	stream, err := h.client.SubscribeEventTypes(streamCtx, hubEventTypes)
	if err != nil {
		attempt.err = err
		h.mu.Lock()
		if h.streamGen == gen {
			h.connecting = false
			h.connected = false
			h.attempt = nil
			h.streamCancel = nil
		}
		h.mu.Unlock()
		close(attempt.done)
		return
	}

	h.mu.Lock()
	if h.closed || h.streamGen != gen {
		h.mu.Unlock()
		attempt.err = errors.New("event hub closed")
		close(attempt.done)
		_ = stream.Close()
		return
	}
	h.connecting = false
	h.connected = true
	h.mu.Unlock()
	close(attempt.done)

	defer stream.Close()
	for {
		ev, readErr := stream.Next()
		if readErr != nil {
			h.handleDrop(gen, readErr)
			return
		}
		if ev == nil || ev.Type == "server.connected" {
			continue
		}
		h.dispatch(ev)
	}
}

func (h *EventHub) handleDrop(gen uint64, readErr error) {
	h.mu.Lock()
	if h.streamGen != gen {
		h.mu.Unlock()
		return
	}
	wasClosed := h.closed
	h.streamGen++
	h.connected = false
	h.connecting = false
	h.attempt = nil
	h.streamCancel = nil
	if h.idleTimer != nil {
		h.idleTimer.Stop()
		h.idleTimer = nil
	}
	listeners := make([]SessionListener, 0, len(h.sessions))
	for _, l := range h.sessions {
		listeners = append(listeners, l)
	}
	clear(h.sessions)
	h.mu.Unlock()

	if wasClosed || len(listeners) == 0 {
		return
	}
	for _, l := range listeners {
		l.OnOpenCodeEvent(HubEvent{Disconnect: readErr})
	}
}

func (h *EventHub) dispatch(ev *Event) {
	switch ev.Type {
	case "permission.asked":
		var req PermissionRequest
		if json.Unmarshal(ev.Data, &req) != nil || req.ID == "" || req.SessionID == "" {
			return
		}
		h.mu.RLock()
		l := h.sessions[req.SessionID]
		h.mu.RUnlock()
		if l != nil {
			reqCopy := req
			l.OnOpenCodeEvent(HubEvent{
				Type:      ev.Type,
				SessionID: req.SessionID,
				PermReq:   &reqCopy,
			})
		}

	case "permission.replied":
		var rep struct {
			SessionID string `json:"sessionID"`
			RequestID string `json:"requestID"`
			Decision  string `json:"decision"`
		}
		if json.Unmarshal(ev.Data, &rep) != nil || rep.RequestID == "" {
			return
		}
		if rep.SessionID != "" {
			h.mu.RLock()
			l := h.sessions[rep.SessionID]
			h.mu.RUnlock()
			if l != nil {
				l.OnOpenCodeEvent(HubEvent{
					Type:         ev.Type,
					SessionID:    rep.SessionID,
					PermReplyID:  rep.RequestID,
					PermDecision: rep.Decision,
				})
				return
			}
		}
		if h.permReplyCb != nil {
			h.permReplyCb(rep.SessionID, rep.RequestID, rep.Decision)
		}

	case "form.created":
		var payload struct {
			Form FormInfo `json:"form"`
		}
		if json.Unmarshal(ev.Data, &payload) != nil || payload.Form.ID == "" || payload.Form.SessionID == "" {
			return
		}
		h.mu.RLock()
		l := h.sessions[payload.Form.SessionID]
		h.mu.RUnlock()
		if l != nil {
			formCopy := payload.Form
			l.OnOpenCodeEvent(HubEvent{
				Type:      ev.Type,
				SessionID: payload.Form.SessionID,
				FormReq:   &formCopy,
			})
		}

	case "form.replied", "form.cancelled":
		var rep struct {
			ID        string `json:"id"`
			SessionID string `json:"sessionID"`
		}
		if json.Unmarshal(ev.Data, &rep) != nil || rep.ID == "" {
			return
		}
		if rep.SessionID != "" {
			h.mu.RLock()
			l := h.sessions[rep.SessionID]
			h.mu.RUnlock()
			if l != nil {
				l.OnOpenCodeEvent(HubEvent{
					Type:        ev.Type,
					SessionID:   rep.SessionID,
					FormReplyID: rep.ID,
				})
				return
			}
		}
		if h.formSettledCb != nil {
			h.formSettledCb(rep.SessionID, rep.ID, ev.Type)
		}

	default:
		var body struct {
			SessionID string        `json:"sessionID"`
			Delta     string        `json:"delta"`
			Text      string        `json:"text"`
			Error     *SessionError `json:"error"`
		}
		if json.Unmarshal(ev.Data, &body) != nil || body.SessionID == "" {
			return
		}
		h.mu.RLock()
		l := h.sessions[body.SessionID]
		h.mu.RUnlock()
		if l != nil {
			l.OnOpenCodeEvent(HubEvent{
				Type:      ev.Type,
				SessionID: body.SessionID,
				Delta:     body.Delta,
				Text:      body.Text,
				Error:     body.Error,
			})
		}
	}
}
