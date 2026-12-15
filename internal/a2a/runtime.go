package a2a

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/LeaflowNET/run-agent/internal/auth"
	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/opencode"
)

const (
	defaultTaskExecutionTimeout = 30 * time.Minute
	defaultCompletedRunnerTTL   = 30 * time.Second
	maxCachedRunners            = 128
	runnerEventBufSize          = 512
	subscriberEventBufSize      = 64
)

var (
	errTaskNotResumable      = errors.New("task is not waiting for input and cannot be resumed")
	errTaskAlreadyRunning    = errors.New("task is already running")
	errTaskContextMismatch   = errors.New("message contextId does not match existing task contextId")
	errInvalidApprovalReply  = errors.New("unrecognized approval reply")
	errInvalidFormReply      = errors.New("invalid form reply")
	errApprovalRequiresAdmin = errors.New("approving escalated permissions requires agent:admin scope (reply \"reject\" to decline or approve from the Console)")
)

type ctxLockEntry struct {
	sem  chan struct{}
	refs int
}

// Runtime owns active and recently-completed A2A task runners, maps OpenCode
// sessions, pending permission requests, and paused contexts in O(1), and shares
// a single lazy opencode.EventHub.
type Runtime struct {
	config       *config.Reloader
	opencode     *opencode.Client
	state        *StateStore
	push         *PushDispatcher
	logger       *slog.Logger
	clock        func() time.Time
	hub          *opencode.EventHub
	completedTTL time.Duration
	execTimeout  time.Duration

	baseCtx    context.Context
	baseCancel context.CancelFunc

	ctxLocksMu sync.Mutex
	ctxLocks   map[string]*ctxLockEntry

	mu          sync.RWMutex
	closed      bool
	runners     map[string]*taskRunner
	bySession   map[string]*taskRunner
	byInputReq  map[string]*taskRunner
	pausedByCtx map[string]string
	evictTimer  map[string]*time.Timer
	wg          sync.WaitGroup
}

func newRuntime(
	reloader *config.Reloader,
	oc *opencode.Client,
	state *StateStore,
	push *PushDispatcher,
	idleGrace time.Duration,
	clock func() time.Time,
	logger *slog.Logger,
) *Runtime {
	if logger == nil {
		logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	rt := &Runtime{
		config:       reloader,
		opencode:     oc,
		state:        state,
		push:         push,
		logger:       logger,
		clock:        clock,
		completedTTL: defaultCompletedRunnerTTL,
		execTimeout:  defaultTaskExecutionTimeout,
		baseCtx:      ctx,
		baseCancel:   cancel,
		ctxLocks:     make(map[string]*ctxLockEntry),
		runners:      make(map[string]*taskRunner),
		bySession:    make(map[string]*taskRunner),
		byInputReq:   make(map[string]*taskRunner),
		pausedByCtx:  make(map[string]string),
		evictTimer:   make(map[string]*time.Timer),
	}
	rt.hub = opencode.NewEventHub(oc, idleGrace, logger, rt.handlePermissionRepliedFallback, rt.handleFormSettledFallback)
	return rt
}

func (rt *Runtime) now() time.Time {
	if rt != nil && rt.clock != nil {
		return rt.clock()
	}
	return time.Now()
}

func (rt *Runtime) notifyPush(task *Task) {
	if rt == nil || rt.push == nil || rt.state == nil || task == nil {
		return
	}
	configs := rt.state.SnapshotPushConfigs(task.ID)
	if len(configs) == 0 {
		return
	}
	rt.push.Enqueue(task, configs)
}

func (rt *Runtime) attachInlinePushConfig(taskID string, inline *TaskPushNotificationConfig) error {
	if inline == nil {
		return nil
	}
	cp := clonePushConfig(inline)
	cp.TaskID = taskID
	if _, err := rt.state.PutPushConfig(cp); err != nil {
		return &requestError{
			httpStatus: 400,
			rpcCode:    -32602,
			grpcStatus: "INVALID_ARGUMENT",
			reason:     "INVALID_PARAMS",
			message:    err.Error(),
		}
	}
	return nil
}

// lockContext acquires a per-contextId mutual exclusion semaphore respecting ctx cancellation
// and automatically evicts idle entries when no waiters remain.
func (rt *Runtime) lockContext(ctx context.Context, contextID string) (func(), error) {
	rt.ctxLocksMu.Lock()
	entry, ok := rt.ctxLocks[contextID]
	if !ok {
		entry = &ctxLockEntry{sem: make(chan struct{}, 1)}
		rt.ctxLocks[contextID] = entry
	}
	entry.refs++
	rt.ctxLocksMu.Unlock()

	releaseRef := func() {
		rt.ctxLocksMu.Lock()
		entry.refs--
		if entry.refs <= 0 && rt.ctxLocks[contextID] == entry {
			delete(rt.ctxLocks, contextID)
		}
		rt.ctxLocksMu.Unlock()
	}

	select {
	case entry.sem <- struct{}{}:
		return func() {
			<-entry.sem
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

func (rt *Runtime) ensureContextSession(ctx context.Context, cfg config.ShimConfig, contextID string) (*ContextBinding, error) {
	if existing, ok := rt.state.GetContext(contextID); ok && existing.SessionID != "" {
		return existing, nil
	}
	dir, err := resolveWorkspaceDir(cfg, contextID)
	if err != nil {
		return nil, err
	}
	title := "A2A " + contextID
	if len(title) > 64 {
		title = title[:64]
	}
	sess, err := rt.opencode.CreateSession(ctx, title, dir)
	if err != nil {
		return nil, err
	}
	binding := ContextBinding{
		ContextID: contextID,
		SessionID: sess.ID,
		Directory: dir,
	}
	rt.state.PutContext(binding)
	return &binding, nil
}

func (rt *Runtime) createRunner(cfg config.ShimConfig, task *Task, initialMsg Message, ownerID string, detached bool) *taskRunner {
	runCtx, runCancel := context.WithTimeout(rt.baseCtx, rt.execTimeout)
	r := &taskRunner{
		runtime:          rt,
		cfg:              cfg,
		taskID:           task.ID,
		contextID:        task.ContextID,
		ownerID:          ownerID,
		initialMsg:       initialMsg,
		detached:         detached,
		runCtx:           runCtx,
		runCancel:        runCancel,
		task:             cloneTask(task),
		artifactID:       "art_" + uuid.Must(uuid.NewV7()).String(),
		pendingByID:      make(map[string]*pendingInputEntry),
		extRepliedDuring: make(map[string]struct{}),
		doneCh:           make(chan struct{}),
		stateChangedCh:   make(chan struct{}),
		subs:             make(map[*taskSubscriber]struct{}),
		ocEventCh:        make(chan opencode.HubEvent, runnerEventBufSize),
		overflowCh:       make(chan struct{}, 1),
	}

	rt.mu.Lock()
	rt.runners[task.ID] = r
	rt.trimCompletedLocked()
	rt.mu.Unlock()
	return r
}

func (rt *Runtime) getRunner(taskID string) *taskRunner {
	if rt == nil || taskID == "" {
		return nil
	}
	rt.mu.RLock()
	r := rt.runners[taskID]
	rt.mu.RUnlock()
	return r
}

func (rt *Runtime) pausedTaskInContext(contextID string) (string, bool) {
	if rt == nil || contextID == "" {
		return "", false
	}
	rt.mu.RLock()
	taskID, ok := rt.pausedByCtx[contextID]
	rt.mu.RUnlock()
	return taskID, ok
}

func (rt *Runtime) markContextPaused(contextID, taskID string) {
	if contextID == "" || taskID == "" {
		return
	}
	rt.mu.Lock()
	rt.pausedByCtx[contextID] = taskID
	rt.mu.Unlock()
}

func (rt *Runtime) clearContextPaused(contextID, taskID string) {
	if contextID == "" {
		return
	}
	rt.mu.Lock()
	if rt.pausedByCtx[contextID] == taskID {
		delete(rt.pausedByCtx, contextID)
	}
	rt.mu.Unlock()
}

func (rt *Runtime) bindSession(sessionID string, r *taskRunner) {
	if sessionID == "" {
		return
	}
	rt.mu.Lock()
	rt.bySession[sessionID] = r
	rt.mu.Unlock()
}

func (rt *Runtime) unbindSession(sessionID string, r *taskRunner) {
	if sessionID == "" {
		return
	}
	rt.mu.Lock()
	if rt.bySession[sessionID] == r {
		delete(rt.bySession, sessionID)
	}
	rt.mu.Unlock()
}

func (rt *Runtime) bindPendingInput(reqID string, r *taskRunner) {
	if reqID == "" {
		return
	}
	rt.mu.Lock()
	rt.byInputReq[reqID] = r
	rt.mu.Unlock()
}

func (rt *Runtime) unbindPendingInputs(reqIDs []string, r *taskRunner) {
	if len(reqIDs) == 0 {
		return
	}
	rt.mu.Lock()
	for _, reqID := range reqIDs {
		if rt.byInputReq[reqID] == r {
			delete(rt.byInputReq, reqID)
		}
	}
	rt.mu.Unlock()
}

func (rt *Runtime) scheduleEvict(taskID string, r *taskRunner) {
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

func (rt *Runtime) trimCompletedLocked() {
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

// PauseForPermission queues an escalated permission request for the active A2A task on req.SessionID
// and transitions the task into TASK_STATE_INPUT_REQUIRED with a structured permission_request DataPart.
func (rt *Runtime) PauseForPermission(req opencode.PermissionRequest, reason, source string) bool {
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

func (rt *Runtime) handlePermissionRepliedFallback(sessionID, requestID, decision string) {
	if rt == nil || requestID == "" {
		return
	}
	rt.mu.RLock()
	r := rt.byInputReq[requestID]
	if r == nil && sessionID != "" {
		r = rt.bySession[sessionID]
	}
	rt.mu.RUnlock()
	if r != nil {
		r.OnOpenCodeEvent(opencode.HubEvent{
			Type:         "permission.replied",
			SessionID:    sessionID,
			PermReplyID:  requestID,
			PermDecision: decision,
		})
	}
}

func (rt *Runtime) handleFormSettledFallback(sessionID, formID, evType string) {
	if rt == nil || formID == "" {
		return
	}
	rt.mu.RLock()
	r := rt.byInputReq[formID]
	if r == nil && sessionID != "" {
		r = rt.bySession[sessionID]
	}
	rt.mu.RUnlock()
	if r != nil {
		r.OnOpenCodeEvent(opencode.HubEvent{
			Type:        evType,
			SessionID:   sessionID,
			FormReplyID: formID,
		})
	}
}

// Close cancels all active task runners, clears timers, and shuts down the shared SSE hub.
func (rt *Runtime) Close() {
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

const (
	pendingKindPermission = "permission"
	pendingKindForm       = "form"
)

type pendingInputEntry struct {
	kind   string
	id     string
	perm   opencode.PermissionRequest
	form   opencode.FormInfo
	reason string
	source string
}

type taskSubscriber struct {
	ch          chan StreamEvent
	closeOnWait bool
}

type taskSubscription struct {
	initialTask *Task
	catchupText string
	artifactID  string
	ch          <-chan StreamEvent
	unsub       func()
}

type taskRunner struct {
	runtime    *Runtime
	cfg        config.ShimConfig
	taskID     string
	contextID  string
	ownerID    string
	initialMsg Message
	detached   bool

	runCtx    context.Context
	runCancel context.CancelFunc

	mu               sync.Mutex
	started          bool
	task             *Task
	sessionID        string
	artifactID       string
	accumulated      strings.Builder
	emittedAny       bool
	stepDeltaEmitted bool
	paused           bool
	resuming         bool
	pendingOrder     []string
	pendingByID      map[string]*pendingInputEntry
	extRepliedDuring map[string]struct{}
	finished         bool
	doneCh           chan struct{}
	stateChangedCh   chan struct{}
	subs             map[*taskSubscriber]struct{}
	ocEventCh        chan opencode.HubEvent
	overflowed       atomic.Bool
	overflowCh       chan struct{}
}

func (r *taskRunner) isFinished() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finished
}

func (r *taskRunner) isPaused() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.paused && !r.finished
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

	r.runtime.mu.Lock()
	if r.runtime.closed {
		r.runtime.mu.Unlock()
		r.finalize(StateCanceled, "", "agent shim is shutting down")
		r.runCancel()
		return
	}
	r.runtime.wg.Add(1)
	r.runtime.mu.Unlock()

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

	snap := cloneTask(r.task)
	normalizeTaskV1InPlace(snap)
	catchup := ""
	artID := r.artifactID
	if !r.finished && !r.paused && r.accumulated.Len() > 0 {
		catchup = r.accumulated.String()
	}

	if r.finished || (closeOnWait && r.paused) {
		closedCh := make(chan StreamEvent)
		close(closedCh)
		return &taskSubscription{
			initialTask: snap,
			artifactID:  artID,
			ch:          closedCh,
			unsub:       func() {},
		}
	}

	sub := &taskSubscriber{
		ch:          make(chan StreamEvent, subscriberEventBufSize),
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

func (r *taskRunner) WaitUntilYieldOrDone(ctx context.Context) (*Task, error) {
	for {
		r.mu.Lock()
		if r.finished || r.paused {
			snap := cloneTask(r.task)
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

// OnOpenCodeEvent implements opencode.SessionListener. Strictly non-blocking.
func (r *taskRunner) OnOpenCodeEvent(ev opencode.HubEvent) {
	select {
	case r.ocEventCh <- ev:
	default:
		if r.overflowed.CompareAndSwap(false, true) {
			select {
			case r.overflowCh <- struct{}{}:
			default:
			}
		}
	}
}

func (r *taskRunner) notifyStateChangedLocked() {
	close(r.stateChangedCh)
	r.stateChangedCh = make(chan struct{})
}

func (r *taskRunner) broadcastLocked(ev StreamEvent, closeAll, closeWaiters bool, skip *taskSubscriber) {
	for sub := range r.subs {
		if sub == skip {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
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

func (r *taskRunner) persistAndPush(snap *Task) {
	r.runtime.state.PutTask(snap)
	r.runtime.notifyPush(snap)
}

func (r *taskRunner) transitionWorkingLocked(nowTS string, skip *taskSubscriber) *Task {
	st := TaskStatus{
		State:     StateWorking,
		Timestamp: nowTS,
	}
	r.task.Status = st
	r.paused = false
	r.notifyStateChangedLocked()
	r.broadcastLocked(StreamEvent{
		StatusUpdate: &StatusUpdateEvent{
			TaskID:    r.taskID,
			ContextID: r.contextID,
			Status:    st,
		},
	}, false, false, skip)
	return cloneTask(r.task)
}

func (r *taskRunner) applyPendingStatusLocked(entry *pendingInputEntry, nowTS string) *Task {
	if r.task.Metadata == nil {
		r.task.Metadata = map[string]any{}
	}
	r.clearPendingMetaLocked()
	r.task.Metadata["pending_input_type"] = entry.kind
	r.task.Metadata["pending_input_count"] = len(r.pendingOrder)

	var summary string
	var dataPart map[string]any
	if entry.kind == pendingKindForm {
		r.task.Metadata["pending_form_id"] = entry.form.ID
		if strings.TrimSpace(entry.form.Title) != "" {
			r.task.Metadata["pending_form_title"] = entry.form.Title
		}
		summary = buildFormPromptSummary(entry.form)
		dataPart = buildFormDataPart(entry.form)
	} else {
		r.task.Metadata["pending_permission_id"] = entry.perm.ID
		r.task.Metadata["pending_permission_action"] = entry.perm.Action
		r.task.Metadata["pending_permission_count"] = len(r.pendingOrder)
		summary = buildPermissionPromptSummary(entry.perm, entry.reason)
		dataPart = map[string]any{
			"type":              "permission_request",
			"request_id":        entry.perm.ID,
			"session_id":        entry.perm.SessionID,
			"action":            entry.perm.Action,
			"resources":         append([]string(nil), entry.perm.Resources...),
			"reason":            entry.reason,
			"source":            entry.source,
			"allowed_decisions": []string{"once", "always", "reject"},
		}
		if len(entry.perm.Metadata) > 0 {
			dataPart["metadata"] = cloneAnyMap(entry.perm.Metadata)
		}
	}

	statusMsg := &Message{
		MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
		Role:      RoleAgent,
		ContextID: r.contextID,
		TaskID:    r.taskID,
		Parts: []Part{
			NewTextPart(summary),
			{
				Data:      dataPart,
				MediaType: "application/json",
			},
		},
	}
	st := TaskStatus{
		State:     StateInputRequired,
		Message:   statusMsg,
		Timestamp: nowTS,
	}
	r.paused = true
	r.task.Status = st
	r.notifyStateChangedLocked()
	r.broadcastLocked(StreamEvent{
		StatusUpdate: &StatusUpdateEvent{
			TaskID:    r.taskID,
			ContextID: r.contextID,
			Status:    cloneTaskStatus(st),
		},
	}, false, true, nil)
	return cloneTask(r.task)
}

func (r *taskRunner) removePendingLocked(reqID string) bool {
	if _, ok := r.pendingByID[reqID]; !ok {
		return false
	}
	delete(r.pendingByID, reqID)
	for i, id := range r.pendingOrder {
		if id == reqID {
			r.pendingOrder = append(r.pendingOrder[:i], r.pendingOrder[i+1:]...)
			break
		}
	}
	return true
}

func (r *taskRunner) clearPendingMetaLocked() {
	if r.task.Metadata != nil {
		delete(r.task.Metadata, "pending_permission_id")
		delete(r.task.Metadata, "pending_permission_action")
		delete(r.task.Metadata, "pending_permission_count")
		delete(r.task.Metadata, "pending_form_id")
		delete(r.task.Metadata, "pending_form_title")
		delete(r.task.Metadata, "pending_input_type")
		delete(r.task.Metadata, "pending_input_count")
	}
}

func (r *taskRunner) updatePendingCountMetaLocked() {
	if r.task.Metadata == nil {
		r.task.Metadata = map[string]any{}
	}
	r.task.Metadata["pending_input_count"] = len(r.pendingOrder)
	if len(r.pendingOrder) > 0 {
		if front := r.pendingByID[r.pendingOrder[0]]; front != nil && front.kind == pendingKindPermission {
			r.task.Metadata["pending_permission_count"] = len(r.pendingOrder)
		}
	}
}

func (r *taskRunner) pauseForPendingInput(entry *pendingInputEntry) bool {
	if entry == nil || entry.id == "" {
		return false
	}
	nowTS := formatTimestamp(r.runtime.now())

	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return false
	}
	if _, dup := r.pendingByID[entry.id]; dup {
		r.mu.Unlock()
		return false
	}
	r.pendingByID[entry.id] = entry
	r.pendingOrder = append(r.pendingOrder, entry.id)

	var snap *Task
	if len(r.pendingOrder) == 1 {
		snap = r.applyPendingStatusLocked(entry, nowTS)
	} else {
		r.updatePendingCountMetaLocked()
		snap = cloneTask(r.task)
	}
	r.mu.Unlock()

	r.runtime.bindPendingInput(entry.id, r)
	r.runtime.markContextPaused(r.contextID, r.taskID)
	r.persistAndPush(snap)
	return true
}

func (r *taskRunner) pauseForPermission(req opencode.PermissionRequest, reason, source string) bool {
	return r.pauseForPendingInput(&pendingInputEntry{
		kind:   pendingKindPermission,
		id:     req.ID,
		perm:   req,
		reason: reason,
		source: source,
	})
}

func (r *taskRunner) pauseForForm(form opencode.FormInfo) bool {
	return r.pauseForPendingInput(&pendingInputEntry{
		kind: pendingKindForm,
		id:   form.ID,
		form: form,
	})
}

func (r *taskRunner) handleExternalInputResolved(requestID string) {
	nowTS := formatTimestamp(r.runtime.now())

	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		return
	}
	if r.resuming {
		if requestID != "" {
			r.extRepliedDuring[requestID] = struct{}{}
		}
		r.mu.Unlock()
		return
	}
	if !r.paused || len(r.pendingOrder) == 0 {
		r.mu.Unlock()
		return
	}
	targetID := requestID
	if targetID == "" {
		targetID = r.pendingOrder[0]
	}
	wasFront := len(r.pendingOrder) > 0 && r.pendingOrder[0] == targetID
	if !r.removePendingLocked(targetID) {
		r.mu.Unlock()
		return
	}
	var snap *Task
	clearedPause := false
	if len(r.pendingOrder) > 0 {
		if wasFront {
			snap = r.applyPendingStatusLocked(r.pendingByID[r.pendingOrder[0]], nowTS)
		} else {
			r.updatePendingCountMetaLocked()
			snap = cloneTask(r.task)
		}
	} else {
		r.clearPendingMetaLocked()
		snap = r.transitionWorkingLocked(nowTS, nil)
		clearedPause = true
	}
	r.mu.Unlock()

	r.runtime.unbindPendingInputs([]string{targetID}, r)
	if clearedPause {
		r.runtime.clearContextPaused(r.contextID, r.taskID)
	}
	r.persistAndPush(snap)
}

func (r *taskRunner) Resume(ctx context.Context, ident *auth.Identity, msg Message, wantStream bool, inlinePush *TaskPushNotificationConfig) (*taskSubscription, error) {
	r.mu.Lock()
	if r.finished || !r.paused || len(r.pendingOrder) == 0 {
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
	frontID := r.pendingOrder[0]
	pendingSnapshot := make(map[string]*pendingInputEntry, len(r.pendingOrder))
	permPendingIDs := make(map[string]struct{}, len(r.pendingOrder))
	for _, id := range r.pendingOrder {
		if entry := r.pendingByID[id]; entry != nil {
			cp := *entry
			pendingSnapshot[id] = &cp
			if entry.kind == pendingKindPermission {
				permPendingIDs[id] = struct{}{}
			}
		}
	}
	sessID := r.sessionID
	r.mu.Unlock()

	explicitID, err := extractExplicitPendingTargetID(msg)
	if err != nil {
		return nil, err
	}
	targetID := frontID
	if explicitID != "" {
		if _, ok := pendingSnapshot[explicitID]; !ok {
			frontEntry := pendingSnapshot[frontID]
			if frontEntry != nil && frontEntry.kind == pendingKindForm {
				return nil, fmt.Errorf("%w: form_id %q does not match any pending form (front=%q)", errInvalidFormReply, explicitID, frontID)
			}
			return nil, fmt.Errorf("%w: request_id %q does not match any pending permission (front=%q)", errInvalidApprovalReply, explicitID, frontID)
		}
		targetID = explicitID
	}
	targetEntry := pendingSnapshot[targetID]
	if targetEntry == nil {
		return nil, errTaskNotResumable
	}

	var parsedPerm parsedPermissionReply
	var parsedForm parsedFormReply
	if targetEntry.kind == pendingKindForm {
		parsedForm, err = parseFormResumeMessage(msg, targetEntry.form)
		if err != nil {
			return nil, err
		}
	} else {
		parsedPerm, err = parsePermissionResumeMessage(msg, frontID, permPendingIDs)
		if err != nil {
			return nil, err
		}
		if parsedPerm.RequestID != "" {
			targetID = parsedPerm.RequestID
		}
		if parsedPerm.Decision != "reject" && !ident.IsAdmin() {
			return nil, errApprovalRequiresAdmin
		}
	}

	if strings.TrimSpace(msg.MessageID) == "" {
		msg.MessageID = "msg_" + uuid.Must(uuid.NewV7()).String()
	}
	msg.Role = normalizeV1Role(msg.Role)
	msg.ContextID = r.contextID
	msg.TaskID = r.taskID

	if inlinePush != nil {
		if err := r.runtime.attachInlinePushConfig(r.taskID, inlinePush); err != nil {
			return nil, err
		}
	}

	r.mu.Lock()
	if r.finished || !r.paused {
		r.mu.Unlock()
		return nil, errTaskNotResumable
	}
	if _, stillPending := r.pendingByID[targetID]; !stillPending {
		r.mu.Unlock()
		return nil, errTaskNotResumable
	}
	if r.resuming {
		r.mu.Unlock()
		return nil, errTaskAlreadyRunning
	}
	r.resuming = true
	clear(r.extRepliedDuring)

	historyIdx := len(r.task.History)
	r.task.History = append(r.task.History, msg)

	var sub *taskSubscriber
	var resultSub *taskSubscription
	nowTS := formatTimestamp(r.runtime.now())
	workingSnap := cloneTask(r.task)
	if len(r.pendingOrder) == 1 {
		if workingSnap.Metadata != nil {
			delete(workingSnap.Metadata, "pending_permission_id")
			delete(workingSnap.Metadata, "pending_permission_action")
			delete(workingSnap.Metadata, "pending_permission_count")
			delete(workingSnap.Metadata, "pending_form_id")
			delete(workingSnap.Metadata, "pending_form_title")
			delete(workingSnap.Metadata, "pending_input_type")
			delete(workingSnap.Metadata, "pending_input_count")
		}
		workingSnap.Status = TaskStatus{
			State:     StateWorking,
			Timestamp: nowTS,
		}
	}
	normalizeTaskV1InPlace(workingSnap)

	if wantStream {
		sub = &taskSubscriber{
			ch:          make(chan StreamEvent, subscriberEventBufSize),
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

	var replyErr error
	if targetEntry.kind == pendingKindForm {
		if parsedForm.Cancel {
			replyErr = r.runtime.opencode.CancelForm(ctx, sessID, targetID, parsedForm.CancelMessage)
		} else {
			replyErr = r.runtime.opencode.ReplyForm(ctx, sessID, targetID, parsedForm.Answer)
			if errors.Is(replyErr, opencode.ErrInvalidFormAnswer) {
				replyErr = fmt.Errorf("%w: %v", errInvalidFormReply, replyErr)
			}
		}
	} else {
		replyErr = r.runtime.opencode.ReplyPermission(ctx, sessID, targetID, parsedPerm.Decision, parsedPerm.Message)
	}

	r.mu.Lock()
	r.resuming = false
	_, externallyResolved := r.extRepliedDuring[targetID]
	delete(r.extRepliedDuring, targetID)

	var otherExternallyResolved []string
	for extID := range r.extRepliedDuring {
		otherExternallyResolved = append(otherExternallyResolved, extID)
	}
	clear(r.extRepliedDuring)

	if replyErr != nil && !externallyResolved {
		if historyIdx < len(r.task.History) && r.task.History[historyIdx].MessageID == msg.MessageID {
			r.task.History = append(r.task.History[:historyIdx], r.task.History[historyIdx+1:]...)
		}
		if sub != nil {
			if _, ok := r.subs[sub]; ok {
				delete(r.subs, sub)
				close(sub.ch)
			}
		}
		var drainedIDs []string
		var extSnap *Task
		extClearedPause := false
		for _, extID := range otherExternallyResolved {
			if r.removePendingLocked(extID) {
				drainedIDs = append(drainedIDs, extID)
			}
		}
		if len(drainedIDs) > 0 && !r.finished {
			if len(r.pendingOrder) > 0 {
				extSnap = r.applyPendingStatusLocked(r.pendingByID[r.pendingOrder[0]], nowTS)
			} else {
				r.clearPendingMetaLocked()
				extSnap = r.transitionWorkingLocked(nowTS, nil)
				extClearedPause = true
			}
		}
		r.mu.Unlock()
		if len(drainedIDs) > 0 {
			r.runtime.unbindPendingInputs(drainedIDs, r)
		}
		if extClearedPause {
			r.runtime.clearContextPaused(r.contextID, r.taskID)
		}
		if extSnap != nil {
			r.persistAndPush(extSnap)
		}
		return nil, replyErr
	}

	resolvedIDs := []string{targetID}
	r.removePendingLocked(targetID)
	for _, extID := range otherExternallyResolved {
		if r.removePendingLocked(extID) {
			resolvedIDs = append(resolvedIDs, extID)
		}
	}
	var persistSnap *Task
	clearedPause := false
	if !r.finished {
		if len(r.pendingOrder) > 0 {
			nextEntry := r.pendingByID[r.pendingOrder[0]]
			persistSnap = r.applyPendingStatusLocked(nextEntry, nowTS)
		} else {
			r.clearPendingMetaLocked()
			persistSnap = r.transitionWorkingLocked(nowTS, sub)
			clearedPause = true
		}
	} else {
		persistSnap = cloneTask(r.task)
	}
	r.mu.Unlock()

	r.runtime.unbindPendingInputs(resolvedIDs, r)
	if clearedPause {
		r.runtime.clearContextPaused(r.contextID, r.taskID)
	}
	if persistSnap != nil {
		if r.isFinished() {
			r.runtime.state.PutTask(persistSnap)
		} else {
			r.persistAndPush(persistSnap)
		}
	}
	return resultSub, nil
}

// Cancel atomically transitions a non-terminal runner to TASK_STATE_CANCELED.
func (r *taskRunner) Cancel(ctx context.Context, reason string) (*Task, bool) {
	snap, transitioned, sessID, pendingEntries := r.finalize(StateCanceled, "", reason)
	if !transitioned {
		return snap, false
	}
	r.runCancel()

	intCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if sessID != "" {
		for _, entry := range pendingEntries {
			if entry.kind == pendingKindForm {
				_ = r.runtime.opencode.CancelForm(intCtx, sessID, entry.id, "")
			} else {
				_ = r.runtime.opencode.ReplyPermission(intCtx, sessID, entry.id, "reject", "Task canceled by caller")
			}
		}
		_, _ = r.runtime.opencode.InterruptSession(intCtx, sessID)
	}
	return snap, true
}

func (r *taskRunner) finalize(state, replyText, errMsg string) (*Task, bool, string, []*pendingInputEntry) {
	nowTS := formatTimestamp(r.runtime.now())
	v1State := normalizeV1TaskState(state)

	r.mu.Lock()
	if r.finished {
		snap := cloneTask(r.task)
		normalizeTaskV1InPlace(snap)
		r.mu.Unlock()
		return snap, false, "", nil
	}
	r.finished = true
	r.paused = false
	r.resuming = false
	pendingIDs := append([]string(nil), r.pendingOrder...)
	pendingEntries := make([]*pendingInputEntry, 0, len(pendingIDs))
	for _, id := range pendingIDs {
		if entry := r.pendingByID[id]; entry != nil {
			cp := *entry
			pendingEntries = append(pendingEntries, &cp)
		}
	}
	r.pendingOrder = nil
	clear(r.pendingByID)
	clear(r.extRepliedDuring)
	sessID := r.sessionID
	r.clearPendingMetaLocked()

	var statusMsg *Message
	if replyText != "" {
		statusMsg = &Message{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      RoleAgent,
			ContextID: r.contextID,
			TaskID:    r.taskID,
			Parts:     []Part{NewTextPart(replyText)},
		}
		r.task.Artifacts = []Artifact{
			{
				ArtifactID: r.artifactID,
				Name:       "response",
				Parts:      []Part{NewTextPart(replyText)},
			},
		}
		r.task.History = append(r.task.History, *statusMsg)
	} else if errMsg != "" {
		statusMsg = &Message{
			MessageID: "msg_" + uuid.Must(uuid.NewV7()).String(),
			Role:      RoleAgent,
			ContextID: r.contextID,
			TaskID:    r.taskID,
			Parts:     []Part{NewTextPart(errMsg)},
		}
	}
	r.task.Status = TaskStatus{
		State:     v1State,
		Message:   statusMsg,
		Timestamp: nowTS,
	}

	r.broadcastLocked(StreamEvent{
		StatusUpdate: &StatusUpdateEvent{
			TaskID:    r.taskID,
			ContextID: r.contextID,
			Status:    cloneTaskStatus(r.task.Status),
		},
	}, true, true, nil)

	snap := cloneTask(r.task)
	normalizeTaskV1InPlace(snap)
	r.notifyStateChangedLocked()
	close(r.doneCh)
	r.mu.Unlock()

	r.runtime.unbindPendingInputs(pendingIDs, r)
	r.runtime.clearContextPaused(r.contextID, r.taskID)
	if sessID != "" {
		r.runtime.unbindSession(sessID, r)
		r.runtime.hub.Detach(sessID, r)
	}
	r.persistAndPush(snap)
	r.runtime.scheduleEvict(r.taskID, r)
	return snap, true, sessID, pendingEntries
}

func (r *taskRunner) run() {
	unlock, lockErr := r.runtime.lockContext(r.runCtx, r.contextID)
	if lockErr != nil {
		r.finalize(StateCanceled, "", "request canceled while waiting for context lock")
		return
	}
	defer unlock()

	if r.isFinished() {
		return
	}

	binding, err := r.runtime.ensureContextSession(r.runCtx, r.cfg, r.contextID)
	if err != nil {
		r.finalize(StateFailed, "", err.Error())
		return
	}

	promptText, files, err := prepareInboundPrompt(r.cfg, binding.Directory, r.initialMsg)
	if err != nil {
		r.finalize(StateFailed, "", err.Error())
		return
	}

	nowTS := formatTimestamp(r.runtime.now())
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
	workingSnap := r.transitionWorkingLocked(nowTS, nil)
	r.mu.Unlock()

	r.runtime.bindSession(binding.SessionID, r)
	r.persistAndPush(workingSnap)

	hubErr := r.runtime.hub.Attach(r.runCtx, binding.SessionID, r)

	if err := r.runtime.opencode.SendPrompt(r.runCtx, binding.SessionID, promptText, files); err != nil {
		if hubErr == nil {
			r.runtime.hub.Detach(binding.SessionID, r)
		}
		r.finalize(StateFailed, "", err.Error())
		return
	}

	if hubErr != nil {
		r.finishWithWaitFallback(binding.SessionID)
		return
	}

	finalState := StateCompleted
	finalErr := ""
	sawTerminal := false
	needsWaitRecovery := false

	for {
		select {
		case <-r.doneCh:
			return
		case <-r.runCtx.Done():
			if errors.Is(r.runCtx.Err(), context.DeadlineExceeded) {
				finalState = StateFailed
				finalErr = "task execution timed out"
				goto done
			}
			r.Cancel(context.Background(), "request canceled")
			return
		case <-r.overflowCh:
			needsWaitRecovery = true
			goto done
		case ev := <-r.ocEventCh:
			if ev.Disconnect != nil {
				if r.isFinished() || r.runCtx.Err() != nil {
					goto done
				}
				if r.isPaused() && r.reconnectHub(binding.SessionID) {
					continue
				}
				needsWaitRecovery = true
				goto done
			}
			switch ev.Type {
			case "session.text.delta":
				if ev.Delta != "" {
					r.mu.Lock()
					r.accumulated.WriteString(ev.Delta)
					appendFlag := r.emittedAny
					r.emittedAny = true
					r.stepDeltaEmitted = true
					artID := r.artifactID
					r.broadcastLocked(StreamEvent{
						ArtifactUpdate: &ArtifactUpdateEvent{
							TaskID:    r.taskID,
							ContextID: r.contextID,
							Artifact: Artifact{
								ArtifactID: artID,
								Name:       "response",
								Parts:      []Part{NewTextPart(ev.Delta)},
							},
							Append:    appendFlag,
							LastChunk: false,
						},
					}, false, false, nil)
					r.mu.Unlock()
				}

			case "session.text.ended":
				r.mu.Lock()
				if !r.stepDeltaEmitted && ev.Text != "" {
					r.accumulated.WriteString(ev.Text)
					appendFlag := r.emittedAny
					r.emittedAny = true
					artID := r.artifactID
					r.broadcastLocked(StreamEvent{
						ArtifactUpdate: &ArtifactUpdateEvent{
							TaskID:    r.taskID,
							ContextID: r.contextID,
							Artifact: Artifact{
								ArtifactID: artID,
								Name:       "response",
								Parts:      []Part{NewTextPart(ev.Text)},
							},
							Append:    appendFlag,
							LastChunk: false,
						},
					}, false, false, nil)
				}
				r.stepDeltaEmitted = false
				r.mu.Unlock()

			case "permission.asked":
				if ev.PermReq != nil {
					snap := r.runtime.config.Snapshot()
					if snap == nil || !config.AutoReviewEnabled(snap.Config) {
						r.pauseForPermission(*ev.PermReq, "Manual approval required by supervised permission policy", "manual_policy")
					}
				}

			case "permission.replied":
				r.handleExternalInputResolved(ev.PermReplyID)

			case "form.created":
				if ev.FormReq != nil {
					r.pauseForForm(*ev.FormReq)
				}

			case "form.replied", "form.cancelled":
				r.handleExternalInputResolved(ev.FormReplyID)

			case "session.step.failed":
				if ev.Error != nil {
					finalErr = ev.Error.String()
				}

			case "session.execution.succeeded":
				finalState = StateCompleted
				finalErr = ""
				sawTerminal = true
				goto done

			case "session.execution.failed":
				finalState = StateFailed
				if ev.Error != nil {
					finalErr = ev.Error.String()
				}
				sawTerminal = true
				goto done

			case "session.execution.interrupted":
				finalState = StateCanceled
				finalErr = ""
				sawTerminal = true
				goto done
			}
		}
	}

done:
	r.runtime.hub.Detach(binding.SessionID, r)
	if r.isFinished() {
		return
	}
	if needsWaitRecovery {
		r.finishWithWaitFallback(binding.SessionID)
		return
	}
	if !sawTerminal && finalState == StateFailed {
		intCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = r.runtime.opencode.InterruptSession(intCtx, binding.SessionID)
		cancel()
	}

	r.mu.Lock()
	fullText := r.accumulated.String()
	emittedAny := r.emittedAny
	artID := r.artifactID
	r.mu.Unlock()

	if fullText == "" && finalState == StateCompleted {
		if msgs, mErr := r.runtime.opencode.ListMessages(r.runCtx, binding.SessionID, 25); mErr == nil {
			replyText, errMsg, _ := opencode.ExtractLatestTurnReply(msgs)
			fullText = replyText
			if errMsg != "" && finalErr == "" {
				finalErr = errMsg
			}
			if fullText != "" {
				r.mu.Lock()
				r.broadcastLocked(StreamEvent{
					ArtifactUpdate: &ArtifactUpdateEvent{
						TaskID:    r.taskID,
						ContextID: r.contextID,
						Artifact: Artifact{
							ArtifactID: artID,
							Name:       "response",
							Parts:      []Part{NewTextPart(fullText)},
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
		r.broadcastLocked(StreamEvent{
			ArtifactUpdate: &ArtifactUpdateEvent{
				TaskID:    r.taskID,
				ContextID: r.contextID,
				Artifact: Artifact{
					ArtifactID: artID,
					Name:       "response",
					Parts:      []Part{NewTextPart("")},
				},
				Append:    true,
				LastChunk: true,
			},
		}, false, false, nil)
		r.mu.Unlock()
	}

	r.finalize(finalState, fullText, finalErr)
}

func (r *taskRunner) reconnectHub(sessionID string) bool {
	backoffs := []time.Duration{200 * time.Millisecond, 500 * time.Millisecond, 1 * time.Second}
	for _, d := range backoffs {
		select {
		case <-r.runCtx.Done():
			return false
		case <-time.After(d):
		}
		if r.isFinished() {
			return false
		}
		if err := r.runtime.hub.Attach(r.runCtx, sessionID, r); err == nil {
			return true
		}
	}
	return false
}

func (r *taskRunner) finishWithWaitFallback(sessionID string) {
	if err := r.runtime.opencode.WaitSession(r.runCtx, sessionID); err != nil {
		if r.runCtx.Err() != nil {
			r.Cancel(context.Background(), "request canceled")
			return
		}
		r.finalize(StateFailed, "", err.Error())
		return
	}
	msgs, err := r.runtime.opencode.ListMessages(r.runCtx, sessionID, 25)
	if err != nil {
		r.finalize(StateFailed, "", err.Error())
		return
	}
	replyText, errMsg, outcome := opencode.ExtractLatestTurnReply(msgs)

	r.mu.Lock()
	alreadyEmitted := r.emittedAny
	artID := r.artifactID
	if replyText == "" {
		replyText = r.accumulated.String()
	}
	if replyText != "" && !alreadyEmitted {
		r.broadcastLocked(StreamEvent{
			ArtifactUpdate: &ArtifactUpdateEvent{
				TaskID:    r.taskID,
				ContextID: r.contextID,
				Artifact: Artifact{
					ArtifactID: artID,
					Name:       "response",
					Parts:      []Part{NewTextPart(replyText)},
				},
				Append:    false,
				LastChunk: true,
			},
		}, false, false, nil)
	} else if alreadyEmitted {
		r.broadcastLocked(StreamEvent{
			ArtifactUpdate: &ArtifactUpdateEvent{
				TaskID:    r.taskID,
				ContextID: r.contextID,
				Artifact: Artifact{
					ArtifactID: artID,
					Name:       "response",
					Parts:      []Part{NewTextPart("")},
				},
				Append:    true,
				LastChunk: true,
			},
		}, false, false, nil)
	}
	r.mu.Unlock()

	state := StateCompleted
	switch outcome {
	case "failed":
		state = StateFailed
	case "interrupted":
		state = StateCanceled
	default:
		if errMsg != "" && replyText == "" {
			state = StateFailed
		}
	}
	r.finalize(state, replyText, errMsg)
}

func prepareInboundPrompt(cfg config.ShimConfig, sessionDir string, msg Message) (string, []opencode.FileAttachment, error) {
	var textParts []string
	var files []opencode.FileAttachment

	for idx, p := range msg.Parts {
		if txt := strings.TrimSpace(p.TextValue()); txt != "" {
			textParts = append(textParts, p.TextValue())
		}
		if p.Data != nil {
			if rawJSON, err := json.MarshalIndent(p.Data, "", "  "); err == nil && string(rawJSON) != "null" {
				textParts = append(textParts, string(rawJSON))
			}
		}
		if strings.TrimSpace(p.Raw) != "" {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.Raw))
			if err != nil {
				return "", nil, fmt.Errorf("decode file part %d: %w", idx, err)
			}
			fname := p.Filename
			if fname == "" {
				fname = fmt.Sprintf("part-%d.bin", idx)
			}
			uri, err := saveInboundA2AFile(sessionDir, cfg.DataRootDir, fname, decoded)
			if err != nil {
				return "", nil, err
			}
			files = append(files, opencode.FileAttachment{URI: uri, Name: fname})
		} else if p.File != nil && strings.TrimSpace(p.File.Bytes) != "" {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.File.Bytes))
			if err != nil {
				return "", nil, fmt.Errorf("decode legacy file part %d: %w", idx, err)
			}
			fname := p.File.Name
			if fname == "" {
				fname = fmt.Sprintf("part-%d.bin", idx)
			}
			uri, err := saveInboundA2AFile(sessionDir, cfg.DataRootDir, fname, decoded)
			if err != nil {
				return "", nil, err
			}
			files = append(files, opencode.FileAttachment{URI: uri, Name: fname})
		} else if strings.TrimSpace(p.URL) != "" {
			textParts = append(textParts, fmt.Sprintf("[Attached URL: %s]", strings.TrimSpace(p.URL)))
		}
	}

	promptText := strings.TrimSpace(strings.Join(textParts, "\n\n"))
	if promptText == "" && len(files) > 0 {
		promptText = "Please inspect the attached files."
	}
	if promptText == "" {
		return "", nil, fmt.Errorf("message contains no text, data, or file parts")
	}
	return promptText, files, nil
}

func hasInboundPromptContent(msg Message) bool {
	for _, p := range msg.Parts {
		if strings.TrimSpace(p.TextValue()) != "" ||
			p.Data != nil ||
			strings.TrimSpace(p.Raw) != "" ||
			strings.TrimSpace(p.URL) != "" ||
			(p.File != nil && (strings.TrimSpace(p.File.Bytes) != "" || strings.TrimSpace(p.File.URI) != "")) {
			return true
		}
	}
	return false
}
