package agentshim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/LeaflowNET/run-agent/internal/agentspec"
)

const (
	defaultEventHubIdleGrace    = 250 * time.Millisecond
	defaultTaskExecutionTimeout = 30 * time.Minute
	defaultCompletedRunnerTTL   = 30 * time.Second
	maxCachedRunners            = 128
	runnerEventBufSize          = 512
	subscriberEventBufSize      = 64
)

var (
	errTaskNotResumable     = errors.New("task is not waiting for input and cannot be resumed")
	errTaskAlreadyRunning   = errors.New("task is already running")
	errTaskContextMismatch  = errors.New("message contextId does not match existing task contextId")
	errInvalidApprovalReply = errors.New("unrecognized approval reply")
)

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
}

// ---------------------------------------------------------------------------
// Lazy, Refcounted Single-Connection OpenCode Event Hub
// ---------------------------------------------------------------------------

type ocRunnerEvent struct {
	Type         string
	SessionID    string
	Delta        string
	Text         string
	Error        *OCSessionError
	PermReq      *OCPermissionRequest
	PermReplyID  string
	PermDecision string
	Disconnect   error
}

type ocSessionListener interface {
	onOCEvent(ev ocRunnerEvent)
}

// OpenCodeEventHub multiplexes ONE loopback SSE connection to OpenCode's /api/event
// across all concurrently active A2A tasks in O(1) by sessionID, and closes the stream
// after a short idle grace period when no tasks are running (0 idle sockets/goroutines).
type OpenCodeEventHub struct {
	opencode    *OpenCodeClient
	logger      *slog.Logger
	idleGrace   time.Duration
	permReplyCb func(sessionID, requestID, decision string)

	mu           sync.RWMutex
	closed       bool
	sessions     map[string]ocSessionListener
	connected    bool
	connecting   bool
	connDone     chan struct{}
	connectErr   error
	streamCancel context.CancelFunc
	streamGen    uint64
	idleTimer    *time.Timer
	wg           sync.WaitGroup
}

func NewOpenCodeEventHub(oc *OpenCodeClient, idleGrace time.Duration, logger *slog.Logger, permReplyCb func(sessionID, requestID, decision string)) *OpenCodeEventHub {
	if idleGrace <= 0 {
		idleGrace = defaultEventHubIdleGrace
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &OpenCodeEventHub{
		opencode:    oc,
		logger:      logger,
		idleGrace:   idleGrace,
		permReplyCb: permReplyCb,
		sessions:    make(map[string]ocSessionListener),
	}
}

// Attach registers listener for sessionID and ensures the shared SSE stream is connected
// before returning so early session.text.delta frames are never missed.
func (h *OpenCodeEventHub) Attach(ctx context.Context, sessionID string, listener ocSessionListener) error {
	if h == nil || h.opencode == nil {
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
		done := make(chan struct{})
		h.connDone = done
		h.connectErr = nil
		streamCtx, cancel := context.WithCancel(context.Background())
		h.streamCancel = cancel
		h.wg.Add(1)
		go h.runStream(streamCtx, gen, done)
	}
	waitCh := h.connDone
	h.mu.Unlock()

	select {
	case <-waitCh:
		h.mu.Lock()
		err := h.connectErr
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
func (h *OpenCodeEventHub) Detach(sessionID string, listener ocSessionListener) {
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

func (h *OpenCodeEventHub) closeIfIdle(gen uint64) {
	h.mu.Lock()
	h.idleTimer = nil
	if len(h.sessions) > 0 || h.streamGen != gen || h.closed {
		h.mu.Unlock()
		return
	}
	cancel := h.streamCancel
	h.streamCancel = nil
	h.connected = false
	h.connecting = false
	h.mu.Unlock()

	if cancel != nil {
		cancel()
	}
}

// Close shuts down the shared SSE stream and waits for the reader goroutine to exit cleanly.
func (h *OpenCodeEventHub) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	if h.idleTimer != nil {
		h.idleTimer.Stop()
		h.idleTimer = nil
	}
	cancel := h.streamCancel
	h.streamCancel = nil
	h.connected = false
	h.connecting = false
	clear(h.sessions)
	h.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	h.wg.Wait()
}

func (h *OpenCodeEventHub) runStream(streamCtx context.Context, gen uint64, done chan struct{}) {
	defer h.wg.Done()

	stream, err := h.opencode.SubscribeEventTypes(streamCtx, hubEventTypes)
	if err != nil {
		h.mu.Lock()
		if h.streamGen == gen {
			h.connecting = false
			h.connected = false
			h.connectErr = err
			h.streamCancel = nil
		}
		h.mu.Unlock()
		close(done)
		return
	}

	h.mu.Lock()
	if h.closed || h.streamGen != gen {
		h.mu.Unlock()
		close(done)
		_ = stream.Close()
		return
	}
	h.connecting = false
	h.connected = true
	h.connectErr = nil
	h.mu.Unlock()
	close(done)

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

func (h *OpenCodeEventHub) handleDrop(gen uint64, readErr error) {
	h.mu.Lock()
	if h.streamGen != gen {
		h.mu.Unlock()
		return
	}
	wasClosed := h.closed
	h.connected = false
	h.connecting = false
	h.streamCancel = nil
	if h.idleTimer != nil {
		h.idleTimer.Stop()
		h.idleTimer = nil
	}
	listeners := make([]ocSessionListener, 0, len(h.sessions))
	for _, l := range h.sessions {
		listeners = append(listeners, l)
	}
	clear(h.sessions)
	h.mu.Unlock()

	if wasClosed || len(listeners) == 0 {
		return
	}
	for _, l := range listeners {
		l.onOCEvent(ocRunnerEvent{Disconnect: readErr})
	}
}

func (h *OpenCodeEventHub) dispatch(ev *OCEvent) {
	switch ev.Type {
	case "permission.asked":
		var req OCPermissionRequest
		if json.Unmarshal(ev.Data, &req) != nil || req.ID == "" || req.SessionID == "" {
			return
		}
		h.mu.RLock()
		l := h.sessions[req.SessionID]
		h.mu.RUnlock()
		if l != nil {
			reqCopy := req
			l.onOCEvent(ocRunnerEvent{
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
				l.onOCEvent(ocRunnerEvent{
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

	default:
		var body struct {
			SessionID string          `json:"sessionID"`
			Delta     string          `json:"delta"`
			Text      string          `json:"text"`
			Error     *OCSessionError `json:"error"`
		}
		if json.Unmarshal(ev.Data, &body) != nil || body.SessionID == "" {
			return
		}
		h.mu.RLock()
		l := h.sessions[body.SessionID]
		h.mu.RUnlock()
		if l != nil {
			l.onOCEvent(ocRunnerEvent{
				Type:      ev.Type,
				SessionID: body.SessionID,
				Delta:     body.Delta,
				Text:      body.Text,
				Error:     body.Error,
			})
		}
	}
}

// ---------------------------------------------------------------------------
// Unified TaskRuntime & TaskEventBroker
// ---------------------------------------------------------------------------

// TaskRuntime owns active and recently-completed A2A task runners, maps OpenCode
// sessions and pending permission requests in O(1), and shares a single OpenCodeEventHub.
type TaskRuntime struct {
	srv          *Server
	hub          *OpenCodeEventHub
	completedTTL time.Duration
	execTimeout  time.Duration

	baseCtx    context.Context
	baseCancel context.CancelFunc

	mu         sync.RWMutex
	closed     bool
	runners    map[string]*taskRunner
	bySession  map[string]*taskRunner
	byPermReq  map[string]*taskRunner
	evictTimer map[string]*time.Timer
	wg         sync.WaitGroup
}

func NewTaskRuntime(srv *Server, idleGrace time.Duration) *TaskRuntime {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &TaskRuntime{
		srv:          srv,
		completedTTL: defaultCompletedRunnerTTL,
		execTimeout:  defaultTaskExecutionTimeout,
		baseCtx:      ctx,
		baseCancel:   cancel,
		runners:      make(map[string]*taskRunner),
		bySession:    make(map[string]*taskRunner),
		byPermReq:    make(map[string]*taskRunner),
		evictTimer:   make(map[string]*time.Timer),
	}
	rt.hub = NewOpenCodeEventHub(srv.opencode, idleGrace, srv.logger, rt.handlePermissionRepliedFallback)
	return rt
}

func (rt *TaskRuntime) CreateRunner(cfg agentspec.ShimConfig, task *A2ATask, initialMsg A2AMessage, detached bool) *taskRunner {
	runCtx, runCancel := context.WithTimeout(rt.baseCtx, rt.execTimeout)
	r := &taskRunner{
		srv:            rt.srv,
		runtime:        rt,
		cfg:            cfg,
		taskID:         task.ID,
		contextID:      task.ContextID,
		initialMsg:     initialMsg,
		detached:       detached,
		runCtx:         runCtx,
		runCancel:      runCancel,
		task:           cloneA2ATask(task),
		artifactID:     "art_" + uuid.Must(uuid.NewV7()).String(),
		doneCh:         make(chan struct{}),
		stateChangedCh: make(chan struct{}),
		subs:           make(map[*taskSubscriber]struct{}),
		ocEventCh:      make(chan ocRunnerEvent, runnerEventBufSize),
	}

	rt.mu.Lock()
	rt.runners[task.ID] = r
	rt.trimCompletedLocked()
	rt.mu.Unlock()
	return r
}

func (rt *TaskRuntime) GetRunner(taskID string) *taskRunner {
	if rt == nil || taskID == "" {
		return nil
	}
	rt.mu.RLock()
	r := rt.runners[taskID]
	rt.mu.RUnlock()
	return r
}

func (rt *TaskRuntime) bindSession(sessionID string, r *taskRunner) {
	if sessionID == "" {
		return
	}
	rt.mu.Lock()
	rt.bySession[sessionID] = r
	rt.mu.Unlock()
}

func (rt *TaskRuntime) unbindSession(sessionID string, r *taskRunner) {
	if sessionID == "" {
		return
	}
	rt.mu.Lock()
	if rt.bySession[sessionID] == r {
		delete(rt.bySession, sessionID)
	}
	rt.mu.Unlock()
}

func (rt *TaskRuntime) bindPermission(reqID string, r *taskRunner) {
	if reqID == "" {
		return
	}
	rt.mu.Lock()
	rt.byPermReq[reqID] = r
	rt.mu.Unlock()
}

func (rt *TaskRuntime) unbindPermission(reqID string, r *taskRunner) {
	if reqID == "" {
		return
	}
	rt.mu.Lock()
	if rt.byPermReq[reqID] == r {
		delete(rt.byPermReq, reqID)
	}
	rt.mu.Unlock()
}

func (rt *TaskRuntime) scheduleEvict(taskID string, r *taskRunner) {
	rt.mu.Lock()
	if rt.closed {
		delete(rt.runners, taskID)
		rt.mu.Unlock()
		return
	}
	if old, ok := rt.evictTimer[taskID]; ok {
		old.Stop()
	}
	rt.evictTimer[taskID] = time.AfterFunc(rt.completedTTL, func() {
		rt.mu.Lock()
		if rt.runners[taskID] == r {
			delete(rt.runners, taskID)
		}
		delete(rt.evictTimer, taskID)
		rt.mu.Unlock()
	})
	rt.trimCompletedLocked()
	rt.mu.Unlock()
}

func (rt *TaskRuntime) trimCompletedLocked() {
	if len(rt.runners) <= maxCachedRunners {
		return
	}
	for id, r := range rt.runners {
		if len(rt.runners) <= maxCachedRunners {
			break
		}
		if r.isFinished() {
			delete(rt.runners, id)
			if t, ok := rt.evictTimer[id]; ok {
				t.Stop()
				delete(rt.evictTimer, id)
			}
		}
	}
}

// PauseForPermission transitions the active A2A task on req.SessionID (if any) into
// TASK_STATE_INPUT_REQUIRED with a structured permission_request DataPart.
func (rt *TaskRuntime) PauseForPermission(req OCPermissionRequest, reason, source string) bool {
	if rt == nil || req.ID == "" || req.SessionID == "" {
		return false
	}
	rt.mu.RLock()
	r := rt.bySession[req.SessionID]
	rt.mu.RUnlock()
	if r == nil {
		return false
	}
	return r.pauseForPermission(req, reason, source)
}

func (rt *TaskRuntime) handlePermissionRepliedFallback(sessionID, requestID, decision string) {
	if rt == nil || requestID == "" {
		return
	}
	rt.mu.RLock()
	r := rt.byPermReq[requestID]
	if r == nil && sessionID != "" {
		r = rt.bySession[sessionID]
	}
	rt.mu.RUnlock()
	if r != nil {
		r.onOCEvent(ocRunnerEvent{
			Type:         "permission.replied",
			SessionID:    sessionID,
			PermReplyID:  requestID,
			PermDecision: decision,
		})
	}
}

// Close cancels all active task runners, clears timers, and shuts down the shared SSE hub.
func (rt *TaskRuntime) Close() {
	if rt == nil {
		return
	}
	rt.mu.Lock()
	if rt.closed {
		rt.mu.Unlock()
		return
	}
	rt.closed = true
	for _, t := range rt.evictTimer {
		t.Stop()
	}
	clear(rt.evictTimer)
	rt.mu.Unlock()

	rt.baseCancel()
	rt.hub.Close()
	rt.wg.Wait()
}

// ---------------------------------------------------------------------------
// Per-Task Runner & Subscriber Fan-Out Broker
// ---------------------------------------------------------------------------

type taskSubscriber struct {
	ch          chan A2AStreamEvent
	closeOnWait bool
}

type taskSubscription struct {
	initialTask *A2ATask
	catchupText string
	artifactID  string
	ch          <-chan A2AStreamEvent
	unsub       func()
}

type taskRunner struct {
	srv        *Server
	runtime    *TaskRuntime
	cfg        agentspec.ShimConfig
	taskID     string
	contextID  string
	initialMsg A2AMessage
	detached   bool

	runCtx    context.Context
	runCancel context.CancelFunc

	mu             sync.Mutex
	started        bool
	task           *A2ATask
	sessionID      string
	artifactID     string
	accumulated    strings.Builder
	emittedAny     bool
	paused         bool
	resuming       bool
	pendingPermID  string
	pendingPermReq *OCPermissionRequest
	finished       bool
	doneCh         chan struct{}
	stateChangedCh chan struct{}
	subs           map[*taskSubscriber]struct{}
	ocEventCh      chan ocRunnerEvent
}

func (r *taskRunner) isFinished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finished
}

func (r *taskRunner) isPausedOrFinished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finished || r.paused
}

func (r *taskRunner) Start() {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return
	}
	r.started = true
	r.mu.Unlock()

	r.runtime.wg.Add(1)
	go func() {
		defer r.runtime.wg.Done()
		defer r.runCancel()
		r.run()
	}()
}

// Subscribe atomically snapshots the task's current state + any already-streamed partial text
// and registers a bounded live event channel so late subscribers never miss or duplicate chunks.
func (r *taskRunner) Subscribe(closeOnWait bool) *taskSubscription {
	r.mu.Lock()
	defer r.mu.Unlock()

	snap := cloneA2ATask(r.task)
	normalizeTaskV1InPlace(snap)
	catchup := ""
	artID := r.artifactID
	if !r.finished && !r.paused && r.emittedAny {
		catchup = r.accumulated.String()
	}

	if r.finished || (closeOnWait && r.paused) {
		closedCh := make(chan A2AStreamEvent)
		close(closedCh)
		return &taskSubscription{
			initialTask: snap,
			artifactID:  artID,
			ch:          closedCh,
			unsub:       func() {},
		}
	}

	sub := &taskSubscriber{
		ch:          make(chan A2AStreamEvent, subscriberEventBufSize),
		closeOnWait: closeOnWait,
	}
	r.subs[sub] = struct{}{}
	return &taskSubscription{
		initialTask: snap,
		catchupText: catchup,
		artifactID:  artID,
		ch:          sub.ch,
		unsub: func() {
			r.mu.Lock()
			if _, ok := r.subs[sub]; ok {
				delete(r.subs, sub)
				close(sub.ch)
			}
			r.mu.Unlock()
		},
	}
}

// WaitUntilYieldOrDone blocks until the task reaches a terminal state, enters
// TASK_STATE_INPUT_REQUIRED, or ctx is canceled.
func (r *taskRunner) WaitUntilYieldOrDone(ctx context.Context) (*A2ATask, error) {
	for {
		r.mu.Lock()
		if r.finished || r.paused {
			snap := cloneA2ATask(r.task)
			normalizeTaskV1InPlace(snap)
			r.mu.Unlock()
			return snap, nil
		}
		ch := r.stateChangedCh
		r.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// onOCEvent implements ocSessionListener. Never blocks the shared SSE reader indefinitely.
func (r *taskRunner) onOCEvent(ev ocRunnerEvent) {
	select {
	case r.ocEventCh <- ev:
	case <-r.runCtx.Done():
	}
}

func (r *taskRunner) notifyStateChangedLocked() {
	close(r.stateChangedCh)
	r.stateChangedCh = make(chan struct{})
}

func (r *taskRunner) broadcastLocked(ev A2AStreamEvent, closeAll, closeWaiters bool, skip *taskSubscriber) {
	for sub := range r.subs {
		if sub == skip {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop oldest buffered frame when a slow subscriber lags so critical status updates get through.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
		if closeAll || (closeWaiters && sub.closeOnWait) {
			delete(r.subs, sub)
			close(sub.ch)
		}
	}
}

func (r *taskRunner) persistAndPush(snap *A2ATask) {
	r.srv.state.PutTask(snap)
	r.srv.notifyPush(snap)
}

func (r *taskRunner) transitionWorkingLocked(nowTS string) (*A2ATask, A2ATaskStatus) {
	st := A2ATaskStatus{
		State:     A2AStateWorking,
		Timestamp: nowTS,
	}
	r.task.Status = st
	r.paused = false
	r.notifyStateChangedLocked()
	r.broadcastLocked(A2AStreamEvent{
		StatusUpdate: &A2AStatusUpdateEvent{
			TaskID:    r.taskID,
			ContextID: r.contextID,
			Status:    st,
		},
	}, false, false, nil)
	return cloneA2ATask(r.task), st
}

// pauseForPermission transitions an active WORKING runner into TASK_STATE_INPUT_REQUIRED.
// Idempotent for duplicate escalations of the same request ID.
func (r *taskRunner) pauseForPermission(req OCPermissionRequest, reason, source string) bool {
	nowTS := formatA2ATimestamp(r.srv.now())

	r.mu.Lock()
	if r.finished || (r.paused && r.pendingPermID == req.ID) {
		r.mu.Unlock()
		return false
	}
	reqCopy := req
	r.paused = true
	r.pendingPermID = req.ID
	r.pendingPermReq = &reqCopy

	if r.task.Metadata == nil {
		r.task.Metadata = map[string]any{}
	}
	r.task.Metadata["pending_permission_id"] = req.ID
	r.task.Metadata["pending_permission_action"] = req.Action

	summary := buildPermissionPromptSummary(req, reason)
	permData := map[string]any{
		"type":              "permission_request",
		"request_id":        req.ID,
		"session_id":        req.SessionID,
		"action":            req.Action,
		"resources":         append([]string(nil), req.Resources...),
		"reason":            reason,
		"source":            source,
		"allowed_decisions": []string{"once", "always", "reject"},
	}
	if len(req.Metadata) > 0 {
		permData["metadata"] = cloneAnyMap(req.Metadata)
	}
	statusMsg := &A2AMessage{
		MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
		Role:      A2ARoleAgent,
		ContextID: r.contextID,
		TaskID:    r.taskID,
		Parts: []A2APart{
			newTextPart(summary),
			{
				Data:      permData,
				MediaType: "application/json",
			},
		},
	}
	st := A2ATaskStatus{
		State:     A2AStateInputRequired,
		Message:   statusMsg,
		Timestamp: nowTS,
	}
	r.task.Status = st
	r.notifyStateChangedLocked()
	r.broadcastLocked(A2AStreamEvent{
		StatusUpdate: &A2AStatusUpdateEvent{
			TaskID:    r.taskID,
			ContextID: r.contextID,
			Status:    cloneA2ATaskStatus(st),
		},
	}, false, true, nil)
	snap := cloneA2ATask(r.task)
	r.mu.Unlock()

	r.runtime.bindPermission(req.ID, r)
	r.persistAndPush(snap)
	return true
}

func (r *taskRunner) handleExternalPermissionReplied(requestID string) {
	nowTS := formatA2ATimestamp(r.srv.now())

	r.mu.Lock()
	if r.finished || !r.paused || r.resuming {
		r.mu.Unlock()
		return
	}
	if r.pendingPermID != "" && requestID != "" && r.pendingPermID != requestID {
		r.mu.Unlock()
		return
	}
	oldReqID := r.pendingPermID
	r.pendingPermID = ""
	r.pendingPermReq = nil
	if r.task.Metadata != nil {
		delete(r.task.Metadata, "pending_permission_id")
		delete(r.task.Metadata, "pending_permission_action")
	}
	snap, _ := r.transitionWorkingLocked(nowTS)
	r.mu.Unlock()

	r.runtime.unbindPermission(oldReqID, r)
	r.persistAndPush(snap)
}

// Resume answers the pending OpenCode permission request for a task paused in
// TASK_STATE_INPUT_REQUIRED and optionally subscribes to the resumed stream with zero race window.
func (r *taskRunner) Resume(ctx context.Context, msg A2AMessage, wantStream bool) (*taskSubscription, error) {
	r.mu.Lock()
	if r.finished || !r.paused || r.pendingPermID == "" {
		r.mu.Unlock()
		return nil, errTaskNotResumable
	}
	if r.resuming {
		r.mu.Unlock()
		return nil, errTaskAlreadyRunning
	}
	if msg.ContextID != "" && msg.ContextID != r.contextID {
		r.mu.Unlock()
		return nil, errTaskContextMismatch
	}
	reqID := r.pendingPermID
	sessID := r.sessionID
	r.mu.Unlock()

	parsed, err := parsePermissionResumeMessage(msg, reqID)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(msg.MessageID) == "" {
		msg.MessageID = "msg_" + uuid.Must(uuid.NewV7()).String()
	}
	msg.Role = normalizeV1Role(msg.Role)
	msg.ContextID = r.contextID
	msg.TaskID = r.taskID

	// Lock runner, mark resuming, and attach subscriber BEFORE calling ReplyPermission so
	// ultra-fast OpenCode responses can never race ahead of the resuming stream.
	r.mu.Lock()
	if r.finished || !r.paused || r.pendingPermID != reqID {
		r.mu.Unlock()
		return nil, errTaskNotResumable
	}
	if r.resuming {
		r.mu.Unlock()
		return nil, errTaskAlreadyRunning
	}
	r.resuming = true

	var sub *taskSubscriber
	var resultSub *taskSubscription
	nowTS := formatA2ATimestamp(r.srv.now())
	workingSnap := cloneA2ATask(r.task)
	workingSnap.History = append(workingSnap.History, msg)
	if workingSnap.Metadata != nil {
		delete(workingSnap.Metadata, "pending_permission_id")
		delete(workingSnap.Metadata, "pending_permission_action")
	}
	workingSnap.Status = A2ATaskStatus{
		State:     A2AStateWorking,
		Timestamp: nowTS,
	}
	normalizeTaskV1InPlace(workingSnap)

	prevArtID := r.artifactID
	prevEmitted := r.emittedAny
	if wantStream {
		// Start a clean artifact segment for the resuming streaming caller while preserving full accumulated text.
		r.artifactID = "art_" + uuid.Must(uuid.NewV7()).String()
		r.emittedAny = false
		sub = &taskSubscriber{
			ch:          make(chan A2AStreamEvent, subscriberEventBufSize),
			closeOnWait: true,
		}
		r.subs[sub] = struct{}{}
		resultSub = &taskSubscription{
			initialTask: workingSnap,
			artifactID:  r.artifactID,
			ch:          sub.ch,
			unsub: func() {
				r.mu.Lock()
				if _, ok := r.subs[sub]; ok {
					delete(r.subs, sub)
					close(sub.ch)
				}
				r.mu.Unlock()
			},
		}
	}
	r.mu.Unlock()

	if err := r.srv.opencode.ReplyPermission(ctx, sessID, reqID, parsed.Decision, parsed.Message); err != nil {
		// Roll back cleanly so the task stays paused in TASK_STATE_INPUT_REQUIRED.
		r.mu.Lock()
		r.resuming = false
		if sub != nil {
			if _, ok := r.subs[sub]; ok {
				delete(r.subs, sub)
				close(sub.ch)
			}
			r.artifactID = prevArtID
			r.emittedAny = prevEmitted
		}
		r.mu.Unlock()
		return nil, err
	}

	r.mu.Lock()
	r.resuming = false
	r.task.History = append(r.task.History, msg)
	var persistSnap *A2ATask
	// Only clear pending permission & transition to WORKING if no newer permission escalation
	// or terminal event already superseded reqID while ReplyPermission was in flight.
	if r.pendingPermID == reqID {
		r.paused = false
		r.pendingPermID = ""
		r.pendingPermReq = nil
		if r.task.Metadata != nil {
			delete(r.task.Metadata, "pending_permission_id")
			delete(r.task.Metadata, "pending_permission_action")
		}
		if !r.finished {
			r.task.Status = A2ATaskStatus{
				State:     A2AStateWorking,
				Timestamp: nowTS,
			}
			r.notifyStateChangedLocked()
			// Notify other subscribers (skip the resuming streaming caller which receives initialTask directly).
			r.broadcastLocked(A2AStreamEvent{
				StatusUpdate: &A2AStatusUpdateEvent{
					TaskID:    r.taskID,
					ContextID: r.contextID,
					Status:    r.task.Status,
				},
			}, false, false, sub)
			persistSnap = cloneA2ATask(r.task)
		}
	}
	r.mu.Unlock()

	r.runtime.unbindPermission(reqID, r)
	if persistSnap != nil {
		r.persistAndPush(persistSnap)
	}
	return resultSub, nil
}

// Cancel transitions a non-terminal runner to TASK_STATE_CANCELED, rejects any pending
// permission request so OpenCode unblocks immediately, and interrupts the session.
func (r *taskRunner) Cancel(ctx context.Context, reason string) (*A2ATask, bool) {
	r.mu.Lock()
	if r.finished {
		snap := cloneA2ATask(r.task)
		normalizeTaskV1InPlace(snap)
		r.mu.Unlock()
		return snap, false
	}
	sessID := r.sessionID
	permID := r.pendingPermID
	r.mu.Unlock()

	snap := r.finalize(A2AStateCanceled, "", reason)
	r.runCancel()

	// Unblock OpenCode outside locks with a bounded timeout.
	intCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if sessID != "" {
		if permID != "" {
			_ = r.srv.opencode.ReplyPermission(intCtx, sessID, permID, "reject", "Task canceled by caller")
		}
		_, _ = r.srv.opencode.InterruptSession(intCtx, sessID)
	}
	return snap, true
}

func (r *taskRunner) finalize(state, replyText, errMsg string) *A2ATask {
	nowTS := formatA2ATimestamp(r.srv.now())
	v1State := normalizeV1TaskState(state)

	r.mu.Lock()
	if r.finished {
		snap := cloneA2ATask(r.task)
		normalizeTaskV1InPlace(snap)
		r.mu.Unlock()
		return snap
	}
	r.finished = true
	r.paused = false
	r.resuming = false
	oldPermID := r.pendingPermID
	r.pendingPermID = ""
	r.pendingPermReq = nil
	sessID := r.sessionID

	if r.task.Metadata != nil {
		delete(r.task.Metadata, "pending_permission_id")
		delete(r.task.Metadata, "pending_permission_action")
	}

	var statusMsg *A2AMessage
	if replyText != "" {
		statusMsg = &A2AMessage{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      A2ARoleAgent,
			ContextID: r.contextID,
			TaskID:    r.taskID,
			Parts:     []A2APart{newTextPart(replyText)},
		}
		r.task.Artifacts = []A2AArtifact{
			{
				ArtifactID: r.artifactID,
				Name:       "response",
				Parts:      []A2APart{newTextPart(replyText)},
			},
		}
		r.task.History = append(r.task.History, *statusMsg)
	} else if errMsg != "" {
		statusMsg = &A2AMessage{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      A2ARoleAgent,
			ContextID: r.contextID,
			TaskID:    r.taskID,
			Parts:     []A2APart{newTextPart(errMsg)},
		}
	}
	r.task.Status = A2ATaskStatus{
		State:     v1State,
		Message:   statusMsg,
		Timestamp: nowTS,
	}

	r.broadcastLocked(A2AStreamEvent{
		StatusUpdate: &A2AStatusUpdateEvent{
			TaskID:    r.taskID,
			ContextID: r.contextID,
			Status:    cloneA2ATaskStatus(r.task.Status),
		},
	}, true, true, nil)

	snap := cloneA2ATask(r.task)
	normalizeTaskV1InPlace(snap)
	r.notifyStateChangedLocked()
	close(r.doneCh)
	r.mu.Unlock()

	if oldPermID != "" {
		r.runtime.unbindPermission(oldPermID, r)
	}
	if sessID != "" {
		r.runtime.unbindSession(sessID, r)
		r.runtime.hub.Detach(sessID, r)
	}
	r.persistAndPush(snap)
	r.runtime.scheduleEvict(r.taskID, r)
	return snap
}

func (r *taskRunner) run() {
	unlock, lockErr := r.srv.lockContext(r.runCtx, r.contextID)
	if lockErr != nil {
		r.finalize(A2AStateCanceled, "", "request canceled while waiting for context lock")
		return
	}
	defer unlock()

	if r.isFinished() {
		return
	}

	binding, err := r.srv.ensureContextSession(r.runCtx, r.cfg, r.contextID)
	if err != nil {
		r.finalize(A2AStateFailed, "", err.Error())
		return
	}

	promptText, files, err := prepareInboundPrompt(r.cfg, binding.Directory, r.initialMsg)
	if err != nil {
		r.finalize(A2AStateFailed, "", err.Error())
		return
	}

	nowTS := formatA2ATimestamp(r.srv.now())
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	r.sessionID = binding.SessionID
	if r.task.Metadata == nil {
		r.task.Metadata = map[string]any{}
	}
	r.task.Metadata["session_id"] = binding.SessionID
	r.task.Metadata["workspace_dir"] = binding.Directory
	workingSnap, _ := r.transitionWorkingLocked(nowTS)
	r.mu.Unlock()

	r.runtime.bindSession(binding.SessionID, r)
	r.persistAndPush(workingSnap)

	// Attach to the shared OpenCode SSE hub BEFORE sending the prompt so early deltas are never missed.
	hubErr := r.runtime.hub.Attach(r.runCtx, binding.SessionID, r)
	if hubErr == nil {
		defer r.runtime.hub.Detach(binding.SessionID, r)
	}

	if err := r.srv.opencode.SendPrompt(r.runCtx, binding.SessionID, promptText, files); err != nil {
		if r.runCtx.Err() != nil {
			r.finalize(A2AStateCanceled, "", "request canceled")
			return
		}
		r.finalize(A2AStateFailed, "", err.Error())
		return
	}

	if hubErr != nil {
		r.finishWithWaitFallback(binding.SessionID)
		return
	}

	finalState := A2AStateFailed
	finalErr := "event stream terminated before execution completed"
	sawTerminal := false
	needsWaitRecovery := false

	for {
		select {
		case <-r.runCtx.Done():
			if !r.isFinished() {
				r.Cancel(context.Background(), "request canceled")
			}
			return

		case ev := <-r.ocEventCh:
			if ev.Disconnect != nil {
				if !r.isFinished() && r.runCtx.Err() == nil {
					needsWaitRecovery = true
				}
				goto done
			}
			switch ev.Type {
			case "session.text.delta":
				if ev.Delta != "" {
					r.mu.Lock()
					r.accumulated.WriteString(ev.Delta)
					appendFlag := r.emittedAny
					r.emittedAny = true
					artID := r.artifactID
					r.broadcastLocked(A2AStreamEvent{
						ArtifactUpdate: &A2AArtifactUpdateEvent{
							TaskID:    r.taskID,
							ContextID: r.contextID,
							Artifact: A2AArtifact{
								ArtifactID: artID,
								Name:       "response",
								Parts:      []A2APart{newTextPart(ev.Delta)},
							},
							Append:    appendFlag,
							LastChunk: false,
						},
					}, false, false, nil)
					r.mu.Unlock()
				}

			case "session.text.ended":
				if ev.Text != "" {
					r.mu.Lock()
					if !r.emittedAny {
						r.accumulated.WriteString(ev.Text)
						r.emittedAny = true
						artID := r.artifactID
						r.broadcastLocked(A2AStreamEvent{
							ArtifactUpdate: &A2AArtifactUpdateEvent{
								TaskID:    r.taskID,
								ContextID: r.contextID,
								Artifact: A2AArtifact{
									ArtifactID: artID,
									Name:       "response",
									Parts:      []A2APart{newTextPart(ev.Text)},
								},
								Append:    false,
								LastChunk: false,
							},
						}, false, false, nil)
					}
					r.mu.Unlock()
				}

			case "permission.asked":
				if ev.PermReq != nil {
					st := r.srv.config.State()
					// When AutoReview is enabled, AutoReviewer evaluates first and calls PauseForPermission
					// only if it decides to escalate. When AutoReview is disabled, pause immediately.
					if st == nil || !autoReviewEnabledForConfig(st.cfg) {
						r.pauseForPermission(*ev.PermReq, "Manual approval required by supervised permission policy", "manual_policy")
					}
				}

			case "permission.replied":
				r.handleExternalPermissionReplied(ev.PermReplyID)

			case "session.step.failed":
				if ev.Error != nil {
					finalErr = ev.Error.String()
				}

			case "session.execution.succeeded":
				finalState = A2AStateCompleted
				finalErr = ""
				sawTerminal = true
				goto done

			case "session.execution.failed":
				finalState = A2AStateFailed
				if ev.Error != nil {
					finalErr = ev.Error.String()
				}
				sawTerminal = true
				goto done

			case "session.execution.interrupted":
				finalState = A2AStateCanceled
				finalErr = ""
				sawTerminal = true
				goto done
			}
		}
	}

done:
	if r.isFinished() {
		return
	}
	if needsWaitRecovery {
		r.finishWithWaitFallback(binding.SessionID)
		return
	}
	if !sawTerminal && finalState == A2AStateFailed {
		intCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = r.srv.opencode.InterruptSession(intCtx, binding.SessionID)
		cancel()
	}

	r.mu.Lock()
	fullText := r.accumulated.String()
	emittedAny := r.emittedAny
	artID := r.artifactID
	r.mu.Unlock()

	if fullText == "" && finalState == A2AStateCompleted {
		if msgs, mErr := r.srv.opencode.ListMessages(r.runCtx, binding.SessionID, 25); mErr == nil {
			replyText, errMsg, _ := extractLatestTurnReply(msgs)
			fullText = replyText
			if errMsg != "" && finalErr == "" {
				finalErr = errMsg
			}
			if fullText != "" {
				r.mu.Lock()
				r.broadcastLocked(A2AStreamEvent{
					ArtifactUpdate: &A2AArtifactUpdateEvent{
						TaskID:    r.taskID,
						ContextID: r.contextID,
						Artifact: A2AArtifact{
							ArtifactID: artID,
							Name:       "response",
							Parts:      []A2APart{newTextPart(fullText)},
						},
						Append:    false,
						LastChunk: true,
					},
				}, false, false, nil)
				r.mu.Unlock()
			}
		}
	} else if emittedAny {
		r.mu.Lock()
		r.broadcastLocked(A2AStreamEvent{
			ArtifactUpdate: &A2AArtifactUpdateEvent{
				TaskID:    r.taskID,
				ContextID: r.contextID,
				Artifact: A2AArtifact{
					ArtifactID: artID,
					Name:       "response",
					Parts:      []A2APart{newTextPart("")},
				},
				Append:    true,
				LastChunk: true,
			},
		}, false, false, nil)
		r.mu.Unlock()
	}

	r.finalize(finalState, fullText, finalErr)
}

func (r *taskRunner) finishWithWaitFallback(sessionID string) {
	if err := r.srv.opencode.WaitSession(r.runCtx, sessionID); err != nil {
		if r.runCtx.Err() != nil {
			r.Cancel(context.Background(), "request canceled")
			return
		}
		r.finalize(A2AStateFailed, "", err.Error())
		return
	}
	msgs, err := r.srv.opencode.ListMessages(r.runCtx, sessionID, 25)
	if err != nil {
		r.finalize(A2AStateFailed, "", err.Error())
		return
	}
	replyText, errMsg, outcome := extractLatestTurnReply(msgs)

	r.mu.Lock()
	alreadyEmitted := r.emittedAny
	artID := r.artifactID
	if replyText == "" {
		replyText = r.accumulated.String()
	}
	if replyText != "" && !alreadyEmitted {
		r.broadcastLocked(A2AStreamEvent{
			ArtifactUpdate: &A2AArtifactUpdateEvent{
				TaskID:    r.taskID,
				ContextID: r.contextID,
				Artifact: A2AArtifact{
					ArtifactID: artID,
					Name:       "response",
					Parts:      []A2APart{newTextPart(replyText)},
				},
				Append:    false,
				LastChunk: true,
			},
		}, false, false, nil)
	} else if alreadyEmitted {
		r.broadcastLocked(A2AStreamEvent{
			ArtifactUpdate: &A2AArtifactUpdateEvent{
				TaskID:    r.taskID,
				ContextID: r.contextID,
				Artifact: A2AArtifact{
					ArtifactID: artID,
					Name:       "response",
					Parts:      []A2APart{newTextPart("")},
				},
				Append:    true,
				LastChunk: true,
			},
		}, false, false, nil)
	}
	r.mu.Unlock()

	state := A2AStateCompleted
	switch outcome {
	case "failed":
		state = A2AStateFailed
	case "interrupted":
		state = A2AStateCanceled
	default:
		if errMsg != "" && replyText == "" {
			state = A2AStateFailed
		}
	}
	r.finalize(state, replyText, errMsg)
}

// ---------------------------------------------------------------------------
// Permission Escalation Formatting & Fail-Closed Resume Parsing
// ---------------------------------------------------------------------------

func buildPermissionPromptSummary(req OCPermissionRequest, reason string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Approval required before executing %q", req.Action)
	if len(req.Resources) > 0 {
		fmt.Fprintf(&b, " on %s", strings.Join(req.Resources, ", "))
	}
	if cmd := extractShellCommand(req); cmd != "" && (strings.EqualFold(req.Action, "shell") || strings.EqualFold(req.Action, "bash")) {
		if len(cmd) > 240 {
			cmd = cmd[:240] + "..."
		}
		fmt.Fprintf(&b, "\nCommand: %s", cmd)
	}
	if strings.TrimSpace(reason) != "" {
		fmt.Fprintf(&b, "\nReason: %s", strings.TrimSpace(reason))
	}
	fmt.Fprintf(&b, "\nReply to this task with \"once\", \"always\", or \"reject\" (or JSON {\"decision\":\"once\"|\"always\"|\"reject\"}). Request ID: %s", req.ID)
	return b.String()
}

type parsedPermissionReply struct {
	Decision string // "once" | "always" | "reject"
	Message  string
}

// parsePermissionResumeMessage parses an explicit approval/rejection decision from an A2A
// resume message. Strictly fail-closed: ambiguous or unrecognized text returns an error
// rather than guessing approval.
func parsePermissionResumeMessage(msg A2AMessage, expectedReqID string) (parsedPermissionReply, error) {
	// Priority 1: Structured JSON DataPart.
	for _, p := range msg.Parts {
		obj, ok := p.Data.(map[string]any)
		if !ok || len(obj) == 0 {
			continue
		}
		if reqID := firstNonEmptyString(obj, "request_id", "requestId"); reqID != "" && expectedReqID != "" && reqID != expectedReqID {
			return parsedPermissionReply{}, fmt.Errorf("%w: request_id %q does not match pending request %q", errInvalidApprovalReply, reqID, expectedReqID)
		}
		note := firstNonEmptyString(obj, "message", "reason")
		if rawDec := firstNonEmptyString(obj, "decision", "reply", "action"); rawDec != "" {
			if dec, ok := normalizeApprovalToken(rawDec); ok {
				return parsedPermissionReply{Decision: dec, Message: note}, nil
			}
			return parsedPermissionReply{}, fmt.Errorf("%w: invalid decision %q (expected once, always, or reject)", errInvalidApprovalReply, rawDec)
		}
		for _, boolKey := range []string{"approve", "approved", "allow"} {
			if v, exists := obj[boolKey]; exists {
				if b, isBool := v.(bool); isBool {
					if !b {
						return parsedPermissionReply{Decision: "reject", Message: note}, nil
					}
					if always, ok := obj["always"].(bool); ok && always {
						return parsedPermissionReply{Decision: "always", Message: note}, nil
					}
					return parsedPermissionReply{Decision: "once", Message: note}, nil
				}
			}
		}
	}

	// Priority 2: Plain TextPart.
	var textParts []string
	for _, p := range msg.Parts {
		if txt := strings.TrimSpace(p.TextValue()); txt != "" {
			textParts = append(textParts, txt)
		}
	}
	combined := strings.TrimSpace(strings.Join(textParts, " "))
	if combined != "" {
		// Also accept raw JSON object inside text part (e.g. from CLI users pasting JSON).
		if strings.HasPrefix(combined, "{") && strings.HasSuffix(combined, "}") {
			var obj map[string]any
			if json.Unmarshal([]byte(combined), &obj) == nil && len(obj) > 0 {
				return parsePermissionResumeMessage(A2AMessage{
					Parts: []A2APart{{Data: obj}},
				}, expectedReqID)
			}
		}
		if dec, note, ok := parseApprovalPhrase(combined); ok {
			return parsedPermissionReply{Decision: dec, Message: note}, nil
		}
	}

	return parsedPermissionReply{}, fmt.Errorf(
		"%w: task is waiting for permission approval (request_id=%s); reply with \"once\", \"always\", or \"reject\", or JSON {\"decision\":\"once\"|\"always\"|\"reject\"}",
		errInvalidApprovalReply,
		expectedReqID,
	)
}

func firstNonEmptyString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k].(string); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func normalizeApprovalToken(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "always", "allow_always", "allow-always", "总是允许", "永久允许":
		return "always", true
	case "once", "allow", "allow_once", "allow-once", "approve", "approved", "yes", "y", "ok", "proceed", "confirm", "允许", "同意", "批准", "确认", "继续", "好", "可以":
		return "once", true
	case "reject", "rejected", "deny", "denied", "no", "n", "decline", "refuse", "block", "拒绝", "不允许", "不同意", "取消":
		return "reject", true
	default:
		return "", false
	}
}

func parseApprovalPhrase(raw string) (decision, note string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if dec, matched := normalizeApprovalToken(lower); matched {
		return dec, "", true
	}

	// Check multi-word prefixes and "keyword: reason" / "yes, go ahead" forms.
	type prefixRule struct {
		prefix   string
		decision string
	}
	rules := []prefixRule{
		{"allow always", "always"},
		{"always allow", "always"},
		{"总是允许", "always"},
		{"永久允许", "always"},
		{"allow once", "once"},
		{"go ahead", "once"},
		{"once", "once"},
		{"allow", "once"},
		{"approve", "once"},
		{"yes", "once"},
		{"ok", "once"},
		{"proceed", "once"},
		{"允许", "once"},
		{"同意", "once"},
		{"批准", "once"},
		{"reject", "reject"},
		{"deny", "reject"},
		{"decline", "reject"},
		{"refuse", "reject"},
		{"no", "reject"},
		{"拒绝", "reject"},
		{"不允许", "reject"},
		{"不同意", "reject"},
	}

	for _, rule := range rules {
		if !strings.HasPrefix(lower, rule.prefix) {
			continue
		}
		rest := trimmed[len(rule.prefix):]
		if rest == "" {
			return rule.decision, "", true
		}
		// Require a clean delimiter after the leading keyword so words like "nothing" or "yesterday" never match.
		first := rest[0]
		if first == ' ' || first == ',' || first == ':' || first == ';' || first == '.' || first == '!' || first == '-' ||
			strings.HasPrefix(rest, "，") || strings.HasPrefix(rest, "：") || strings.HasPrefix(rest, "。") || strings.HasPrefix(rest, "！") {
			cleanedNote := strings.TrimSpace(strings.TrimLeft(rest, " ,:;.-!，：。！"))
			if rule.decision == "reject" {
				return "reject", cleanedNote, true
			}
			// For approvals, disallow negated follow-up phrases like "yes, actually no" / "ok don't".
			lowerNote := strings.ToLower(cleanedNote)
			if strings.Contains(lowerNote, "don't") || strings.Contains(lowerNote, "do not") ||
				strings.Contains(lowerNote, "reject") || strings.Contains(lowerNote, "deny") ||
				strings.Contains(lowerNote, "不要") || strings.Contains(lowerNote, "拒绝") {
				return "", "", false
			}
			return rule.decision, "", true
		}
	}
	return "", "", false
}
