package agentshim

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OpenCodeClient speaks OpenCode v2's local HTTP + SSE API on 127.0.0.1:4096.
type OpenCodeClient struct {
	baseURL    string
	authHeader string
	httpClient *http.Client
	streamHTTP *http.Client
}

func NewOpenCodeClient(baseURL, username, password string) *OpenCodeClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = "http://127.0.0.1:4096"
	}
	if strings.TrimSpace(username) == "" {
		username = "opencode"
	}
	authHeader := ""
	if password != "" {
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}
	return &OpenCodeClient{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		authHeader: authHeader,
		httpClient: &http.Client{Timeout: 60 * time.Second},
		streamHTTP: &http.Client{Timeout: 0}, // No overall timeout for Wait / SSE streams; bound by ctx.
	}
}

func (c *OpenCodeClient) BaseURL() string {
	return c.baseURL
}

func (c *OpenCodeClient) AuthHeader() string {
	return c.authHeader
}

func (c *OpenCodeClient) newRequest(ctx context.Context, method, path string, body any) (*http.Request, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return nil, err
	}
	if c.authHeader != "" {
		req.Header.Set("Authorization", c.authHeader)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// HealthCheck probes OpenCode's lightweight GET /api/config endpoint.
func (c *OpenCodeClient) HealthCheck(ctx context.Context) error {
	hCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := c.newRequest(hCtx, http.MethodGet, "/api/config", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("opencode health returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type OCSession struct {
	ID       string `json:"id"`
	Title    string `json:"title,omitempty"`
	Location struct {
		Directory string `json:"directory,omitempty"`
	} `json:"location,omitempty"`
}

func (c *OpenCodeClient) CreateSession(ctx context.Context, title, directory string) (*OCSession, error) {
	payload := map[string]any{}
	if strings.TrimSpace(title) != "" {
		payload["title"] = strings.TrimSpace(title)
	}
	if strings.TrimSpace(directory) != "" {
		payload["location"] = map[string]string{"directory": directory}
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/api/session", payload)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("opencode create session failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var wrap struct {
		Data OCSession `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("decode opencode session: %w", err)
	}
	if wrap.Data.ID == "" {
		// Compatibility fallback if response is un-wrapped.
		var direct OCSession
		if json.Unmarshal(raw, &direct) == nil && direct.ID != "" {
			return &direct, nil
		}
		return nil, fmt.Errorf("opencode create session returned empty id")
	}
	return &wrap.Data, nil
}

type OCFileAttachment struct {
	URI  string `json:"uri"`
	Name string `json:"name,omitempty"`
}

func (c *OpenCodeClient) SendPrompt(ctx context.Context, sessionID, text string, files []OCFileAttachment) error {
	payload := map[string]any{
		"text": text,
	}
	if len(files) > 0 {
		payload["files"] = files
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/api/session/"+url.PathEscape(sessionID)+"/prompt", payload)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("opencode send prompt failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (c *OpenCodeClient) WaitSession(ctx context.Context, sessionID string) error {
	req, err := c.newRequest(ctx, http.MethodPost, "/api/experimental/session/"+url.PathEscape(sessionID)+"/wait", nil)
	if err != nil {
		return err
	}
	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("opencode wait session failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (c *OpenCodeClient) InterruptSession(ctx context.Context, sessionID string) (bool, error) {
	req, err := c.newRequest(ctx, http.MethodPost, "/api/session/"+url.PathEscape(sessionID)+"/interrupt", nil)
	if err != nil {
		return false, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("opencode interrupt failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Interrupted bool `json:"interrupted"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Interrupted, nil
}

type OCAssistantPart struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
	Name string `json:"name,omitempty"`
}

type OCSessionError struct {
	Name    string         `json:"name,omitempty"`
	Message string         `json:"message,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
}

func (e *OCSessionError) String() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if msg, ok := e.Data["message"].(string); ok && msg != "" {
		return msg
	}
	if e.Name != "" {
		return e.Name
	}
	return "session execution failed"
}

type OCMessage struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Text    string            `json:"text,omitempty"`
	Content []OCAssistantPart `json:"content,omitempty"`
	Outcome string            `json:"outcome,omitempty"`
	Error   *OCSessionError   `json:"error,omitempty"`
}

func (c *OpenCodeClient) ListMessages(ctx context.Context, sessionID string, limit int) ([]OCMessage, error) {
	if limit <= 0 {
		limit = 20
	}
	path := fmt.Sprintf("/api/session/%s/message?order=desc&limit=%d", url.PathEscape(sessionID), limit)
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("opencode list messages failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var wrap struct {
		Data []OCMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("decode opencode messages: %w", err)
	}
	return wrap.Data, nil
}

// extractLatestTurnReply walks newest-first messages from ListMessages and returns the concatenated
// assistant text from the most recent turn (stopping before the previous user prompt), plus any error.
func extractLatestTurnReply(descMsgs []OCMessage) (text string, errMsg string, outcome string) {
	var chunks []string
	for _, m := range descMsgs {
		switch m.Type {
		case "idle":
			if outcome == "" {
				outcome = m.Outcome
				if m.Error != nil {
					errMsg = m.Error.String()
				}
			}
		case "assistant":
			if m.Error != nil && errMsg == "" {
				errMsg = m.Error.String()
			}
			var parts []string
			for _, p := range m.Content {
				if p.Type == "text" && p.Text != "" {
					parts = append(parts, p.Text)
				}
			}
			if len(parts) > 0 {
				chunks = append(chunks, strings.Join(parts, ""))
			}
		case "user":
			// Stop at the user message that triggered this turn once we've seen assistant output or an idle marker.
			if len(chunks) > 0 || outcome != "" || errMsg != "" {
				goto done
			}
		}
	}
done:
	// Reverse chunks because descMsgs is newest-first.
	for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
		chunks[i], chunks[j] = chunks[j], chunks[i]
	}
	return strings.TrimSpace(strings.Join(chunks, "\n\n")), errMsg, outcome
}

// OCEvent represents one parsed event frame from OpenCode v2's GET /api/event SSE stream.
type OCEvent struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type OCEventStream struct {
	resp    *http.Response
	scanner *bufio.Scanner
}

func (s *OCEventStream) Close() error {
	if s == nil || s.resp == nil || s.resp.Body == nil {
		return nil
	}
	return s.resp.Body.Close()
}

// Next reads the next SSE event payload from OpenCode's /api/event stream.
func (s *OCEventStream) Next() (*OCEvent, error) {
	var dataLines []string
	for s.scanner.Scan() {
		line := s.scanner.Text()
		if line == "" {
			if len(dataLines) == 0 {
				continue
			}
			payload := strings.Join(dataLines, "\n")
			dataLines = nil
			var ev OCEvent
			if err := json.Unmarshal([]byte(payload), &ev); err != nil {
				continue
			}
			return &ev, nil
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(line[5:]))
		}
	}
	if err := s.scanner.Err(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

// SubscribeEvents opens OpenCode's /api/event SSE stream filtered to session execution & text events.
func (c *OpenCodeClient) SubscribeEvents(ctx context.Context) (*OCEventStream, error) {
	return c.SubscribeEventTypes(ctx, []string{
		"session.execution.started",
		"session.execution.succeeded",
		"session.execution.failed",
		"session.execution.interrupted",
		"session.text.delta",
		"session.text.ended",
		"session.step.failed",
	})
}

// SubscribeEventTypes opens OpenCode's /api/event SSE stream filtered to explicit event types.
func (c *OpenCodeClient) SubscribeEventTypes(ctx context.Context, types []string) (*OCEventStream, error) {
	q := url.Values{}
	for _, t := range types {
		if strings.TrimSpace(t) != "" {
			q.Add("types", t)
		}
	}
	path := "/api/event"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("opencode event subscribe failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	return &OCEventStream{resp: resp, scanner: sc}, nil
}

// OCPermissionRequest mirrors OpenCode v2's Permission.Request payload.
type OCPermissionRequest struct {
	ID        string         `json:"id"`
	SessionID string         `json:"sessionID"`
	Action    string         `json:"action"`
	Resources []string       `json:"resources,omitempty"`
	Save      []string       `json:"save,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	Message   string         `json:"message,omitempty"`
}

// ListPendingPermissions queries GET /api/permission/request for pending approvals across all sessions.
func (c *OpenCodeClient) ListPendingPermissions(ctx context.Context) ([]OCPermissionRequest, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/api/permission/request", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("opencode list permissions failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var wrap struct {
		Data []OCPermissionRequest `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("decode opencode permissions: %w", err)
	}
	return wrap.Data, nil
}

// ReplyPermission answers a pending OpenCode v2 permission request (`decision`: "once" | "always" | "reject").
func (c *OpenCodeClient) ReplyPermission(ctx context.Context, sessionID, requestID, decision, message string) error {
	payload := map[string]any{
		"decision": decision,
	}
	if strings.TrimSpace(message) != "" {
		payload["message"] = strings.TrimSpace(message)
	}
	path := fmt.Sprintf("/api/session/%s/permission/%s/reply", url.PathEscape(sessionID), url.PathEscape(requestID))
	req, err := c.newRequest(ctx, http.MethodPost, path, payload)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("opencode reply permission failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// GenerateSessionText invokes OpenCode v2's stateless POST /api/session/{id}/generate endpoint,
// which evaluates prompt against the session's current context and active model without mutating history.
func (c *OpenCodeClient) GenerateSessionText(ctx context.Context, sessionID, prompt string) (string, error) {
	path := fmt.Sprintf("/api/session/%s/generate", url.PathEscape(sessionID))
	req, err := c.newRequest(ctx, http.MethodPost, path, map[string]string{
		"prompt": prompt,
	})
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("opencode session generate failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var wrap struct {
		Data struct {
			Text string `json:"text"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return "", fmt.Errorf("decode opencode generate response: %w", err)
	}
	return wrap.Data.Text, nil
}
