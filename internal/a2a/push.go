package a2a

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultPushWorkers       = 4
	defaultPushQueueSize     = 128
	defaultPushHTTPTimeout   = 10 * time.Second
	maxPushURLBytes          = 2048
	maxPushIDBytes           = 128
	maxPushTokenBytes        = 512
	maxPushAuthSchemeBytes   = 64
	maxPushAuthCredsBytes    = 2048
	maxPushRedirects         = 3
	maxPushResponseDrainSize = 4 << 10
)

var (
	errPushBlocked = errors.New("push notification destination blocked by security policy")

	// Initial delivery + 2 delayed retries (3 total attempts).
	defaultPushRetryBackoffs = []time.Duration{
		1 * time.Second,
		4 * time.Second,
	}

	blockedPushPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // "This" network (RFC 1122)
		netip.MustParsePrefix("100.64.0.0/10"),   // Shared CGNAT (RFC 6598)
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 Relay Anycast (RFC 7526)
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Broadcast
		netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6
		netip.MustParsePrefix("::ffff:0:0:0/96"), // SIIT IPv4-translated
		netip.MustParsePrefix("64:ff9b::/96"),    // IPv4-IPv6 NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),  // IPv4-IPv6 NAT64 local-use prefix
		netip.MustParsePrefix("100::/64"),        // Discard-Only
		netip.MustParsePrefix("2001::/32"),       // Teredo tunneling
		netip.MustParsePrefix("2001:db8::/32"),   // Documentation
		netip.MustParsePrefix("2002::/16"),       // 6to4 tunneling
		netip.MustParsePrefix("fec0::/10"),       // Deprecated IPv6 site-local
	}
)

func isPublicPushAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	for _, pfx := range blockedPushPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// ValidatePushURL enforces SSRF-safe webhook destination rules:
// HTTPS-only (unless allowInsecureLocal is explicitly enabled for local tests),
// no userinfo, no control characters, and no loopback/private/link-local/metadata/zoned addresses.
func ValidatePushURL(rawURL string, allowInsecureLocal bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%w: push notification url is required", errPushBlocked)
	}
	if len(trimmed) > maxPushURLBytes {
		return fmt.Errorf("%w: push notification url exceeds %d bytes", errPushBlocked, maxPushURLBytes)
	}
	if hasControlChars(trimmed) {
		return fmt.Errorf("%w: push notification url contains invalid control characters", errPushBlocked)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid push notification url: %v", errPushBlocked, err)
	}
	if u.User != nil {
		return fmt.Errorf("%w: push notification url must not contain embedded credentials", errPushBlocked)
	}
	scheme := strings.ToLower(u.Scheme)
	if allowInsecureLocal {
		if scheme != "https" && scheme != "http" {
			return fmt.Errorf("%w: push notification url must use https or http scheme", errPushBlocked)
		}
	} else if scheme != "https" {
		return fmt.Errorf("%w: push notification url must use https scheme", errPushBlocked)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("%w: push notification url must include a hostname", errPushBlocked)
	}
	if allowInsecureLocal {
		return nil
	}

	if strings.ContainsRune(host, '%') {
		return fmt.Errorf("%w: IPv6 zone identifiers are not permitted in push notification host", errPushBlocked)
	}
	lowerHost := strings.TrimSuffix(strings.ToLower(host), ".")
	if lowerHost == "localhost" ||
		strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".local") ||
		strings.HasSuffix(lowerHost, ".internal") ||
		lowerHost == "metadata" ||
		lowerHost == "metadata.google.internal" {
		return fmt.Errorf("%w: push notification host %q is blocked by SSRF policy", errPushBlocked, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !isPublicPushAddr(addr) {
			return fmt.Errorf("%w: push notification IP %q is not a public routable address", errPushBlocked, host)
		}
	}
	return nil
}

// ValidatePushConfig validates webhook URL, field lengths, and HTTP header safety
// (rejecting CRLF / NUL / control characters before persistence).
func ValidatePushConfig(cfg *TaskPushNotificationConfig, allowInsecureLocal bool) error {
	if cfg == nil {
		return errors.New("push notification config is required")
	}
	if err := ValidatePushURL(cfg.URL, allowInsecureLocal); err != nil {
		return err
	}
	if len(cfg.ID) > maxPushIDBytes || hasControlChars(cfg.ID) {
		return fmt.Errorf("push notification config id must be <= %d printable ASCII bytes", maxPushIDBytes)
	}
	if len(cfg.Token) > maxPushTokenBytes || hasControlChars(cfg.Token) {
		return fmt.Errorf("push notification token must be <= %d printable bytes without control characters", maxPushTokenBytes)
	}
	if auth := normalizePushAuth(cfg.Authentication); auth != nil {
		if len(auth.Scheme) > maxPushAuthSchemeBytes || hasControlChars(auth.Scheme) || strings.ContainsAny(auth.Scheme, " \t") {
			return fmt.Errorf("push notification authentication scheme is invalid")
		}
		if len(auth.Credentials) > maxPushAuthCredsBytes || hasControlChars(auth.Credentials) {
			return fmt.Errorf("push notification authentication credentials exceed limit or contain invalid characters")
		}
	}
	return nil
}

type PushDispatcherOptions struct {
	Workers            int
	QueueSize          int
	HTTPTimeout        time.Duration
	RetryBackoffs      []time.Duration
	AllowInsecureLocal bool
	Logger             *slog.Logger
}

type pushJob struct {
	taskID  string
	state   string
	cfg     *TaskPushNotificationConfig
	payload []byte
	attempt int
}

// PushDispatcher delivers A2A v1.0 webhook push notifications asynchronously with
// SSRF protection (dial-time IP verification & redirect guards), bounded queues,
// lazy worker startup (0 goroutines at rest), and timer-scheduled retries.
type PushDispatcher struct {
	allowInsecureLocal bool
	workers            int
	retryBackoffs      []time.Duration
	logger             *slog.Logger
	client             *http.Client

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	started bool
	queue   chan pushJob
	timers  map[*time.Timer]struct{}
	wg      sync.WaitGroup
}

func NewPushDispatcher(opts PushDispatcherOptions) *PushDispatcher {
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultPushWorkers
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = defaultPushQueueSize
	}
	timeout := opts.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultPushHTTPTimeout
	}
	backoffs := opts.RetryBackoffs
	if len(backoffs) == 0 {
		backoffs = defaultPushRetryBackoffs
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if opts.AllowInsecureLocal {
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for push host %q", host)
			}
			for _, ip := range ips {
				if !isPublicPushAddr(ip) {
					return nil, fmt.Errorf("%w: push host %q resolved to non-public address %s", errPushBlocked, host, ip.String())
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxPushRedirects {
				return fmt.Errorf("%w: stopped after %d redirects", errPushBlocked, maxPushRedirects)
			}
			if err := ValidatePushURL(req.URL.String(), opts.AllowInsecureLocal); err != nil {
				return err
			}
			orig := via[0].URL
			if !strings.EqualFold(orig.Scheme, req.URL.Scheme) || !strings.EqualFold(orig.Host, req.URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("X-A2A-Notification-Token")
			}
			return nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &PushDispatcher{
		allowInsecureLocal: opts.AllowInsecureLocal,
		workers:            workers,
		retryBackoffs:      append([]time.Duration(nil), backoffs...),
		logger:             logger,
		client:             client,
		ctx:                ctx,
		cancel:             cancel,
		queue:              make(chan pushJob, queueSize),
		timers:             make(map[*time.Timer]struct{}),
	}
}

func (d *PushDispatcher) AllowInsecureLocal() bool {
	return d != nil && d.allowInsecureLocal
}

// Enqueue schedules asynchronous webhook delivery for all push configs attached to task.
func (d *PushDispatcher) Enqueue(task *Task, configs []*TaskPushNotificationConfig) {
	if d == nil || task == nil || len(configs) == 0 {
		return
	}

	raw, err := json.Marshal(StreamEvent{Task: task})
	if err != nil {
		d.logger.Warn("failed to marshal push notification payload", "task_id", task.ID, "err", err)
		return
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	if !d.started {
		d.started = true
		for i := 0; i < d.workers; i++ {
			d.wg.Add(1)
			go d.worker()
		}
	}
	d.mu.Unlock()

	for _, cfg := range configs {
		if cfg == nil || strings.TrimSpace(cfg.URL) == "" {
			continue
		}
		d.enqueueJob(pushJob{
			taskID:  task.ID,
			state:   task.Status.State,
			cfg:     clonePushConfig(cfg),
			payload: raw,
			attempt: 0,
		})
	}
}

func (d *PushDispatcher) enqueueJob(job pushJob) {
	select {
	case d.queue <- job:
	default:
		d.logger.Warn("push notification queue full; dropping delivery",
			"task_id", job.taskID, "config_id", job.cfg.ID, "state", job.state, "attempt", job.attempt+1)
	}
}

// Close cancels in-flight webhook deliveries, stops pending retry timers, and waits for workers to exit.
func (d *PushDispatcher) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	for t := range d.timers {
		t.Stop()
	}
	clear(d.timers)
	d.cancel()
	d.mu.Unlock()
	d.wg.Wait()
	if tr, ok := d.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (d *PushDispatcher) worker() {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case job := <-d.queue:
			d.processJob(job)
		}
	}
}

func (d *PushDispatcher) processJob(job pushJob) {
	if err := ValidatePushURL(job.cfg.URL, d.allowInsecureLocal); err != nil {
		d.logger.Warn("blocked unsafe push notification url",
			"task_id", job.taskID, "config_id", job.cfg.ID, "err", err)
		return
	}
	statusCode, retryable, err := d.deliverOnce(job)
	if err == nil {
		return
	}
	if !retryable || job.attempt >= len(d.retryBackoffs) {
		d.logger.Warn("push notification delivery failed",
			"task_id", job.taskID,
			"config_id", job.cfg.ID,
			"state", job.state,
			"attempt", job.attempt+1,
			"status_code", statusCode,
			"err", err,
		)
		return
	}
	delay := d.retryBackoffs[job.attempt]
	nextJob := job
	nextJob.attempt++
	d.scheduleRetry(delay, nextJob)
}

func (d *PushDispatcher) scheduleRetry(delay time.Duration, job pushJob) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(delay, func() {
		d.mu.Lock()
		delete(d.timers, timer)
		closed := d.closed
		d.mu.Unlock()
		if !closed {
			d.enqueueJob(job)
		}
	})
	d.timers[timer] = struct{}{}
	d.mu.Unlock()
}

func (d *PushDispatcher) deliverOnce(job pushJob) (statusCode int, retryable bool, err error) {
	req, err := http.NewRequestWithContext(d.ctx, http.MethodPost, job.cfg.URL, bytes.NewReader(job.payload))
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "leaflow-agent-shim/a2a-1.0")
	if job.cfg.Token != "" {
		req.Header.Set("X-A2A-Notification-Token", job.cfg.Token)
	}
	if job.cfg.Authentication != nil && job.cfg.Authentication.Credentials != "" {
		authVal := job.cfg.Authentication.Credentials
		if scheme := strings.TrimSpace(job.cfg.Authentication.Scheme); scheme != "" {
			prefix := scheme + " "
			if !strings.HasPrefix(strings.ToLower(authVal), strings.ToLower(prefix)) {
				authVal = prefix + authVal
			}
		}
		req.Header.Set("Authorization", authVal)
	}

	resp, err := d.client.Do(req)
	if err != nil {
		if errors.Is(err, errPushBlocked) || errors.Is(err, context.Canceled) {
			return 0, false, err
		}
		return 0, true, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPushResponseDrainSize))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, false, nil
	}
	isRetryable := resp.StatusCode == http.StatusRequestTimeout ||
		resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= 500
	return resp.StatusCode, isRetryable, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
}
