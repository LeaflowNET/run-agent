// Package opencode implements the loopback OpenCode v2 HTTP/SSE client,
// a lazy refcounted single-connection EventHub, and dynamic model catalog sync.
package opencode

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

// Client speaks OpenCode v2's local HTTP + SSE API on 127.0.0.1:4096.
type Client struct {
	baseURL    string
	authHeader string
	httpClient *http.Client
	streamHTTP *http.Client
}

func NewClient(baseURL, username, password string) *Client {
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
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		authHeader: authHeader,
		httpClient: &http.Client{Timeout: 60 * time.Second},
		streamHTTP: &http.Client{Timeout: 0}, // No overall timeout for Wait / SSE streams; bound by ctx.
	}
}

func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) AuthHeader() string {
	return c.authHeader
}

func (c *Client) newRequest(ctx context.Context, method, path string, body any) (*http.Request, error) {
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
func (c *Client) HealthCheck(ctx context.Context) error {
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

type Session struct {
	ID       string `json:"id"`
	Title    string `json:"title,omitempty"`
	Location struct {
		Directory string `json:"directory,omitempty"`
	} `json:"location,omitempty"`
}

func (c *Client) CreateSession(ctx context.Context, title, directory string) (*Session, error) {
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
		Data Session `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("decode opencode session: %w", err)
	}
	if wrap.Data.ID == "" {
		var direct Session
		if json.Unmarshal(raw, &direct) == nil && direct.ID != "" {
			return &direct, nil
		}
		return nil, fmt.Errorf("opencode create session returned empty id")
	}
	return &wrap.Data, nil
}

type FileAttachment struct {
	URI  string `json:"uri"`
	Name string `json:"name,omitempty"`
}

func (c *Client) SendPrompt(ctx context.Context, sessionID, text string, files []FileAttachment) error {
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

func (c *Client) WaitSession(ctx context.Context, sessionID string) error {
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

func (c *Client) InterruptSession(ctx context.Context, sessionID string) (bool, error) {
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

type AssistantPart struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
	Name string `json:"name,omitempty"`
}

type SessionError struct {
	Name    string         `json:"name,omitempty"`
	Message string         `json:"message,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
}

func (e *SessionError) String() string {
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

type Message struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Text    string          `json:"text,omitempty"`
	Content []AssistantPart `json:"content,omitempty"`
	Outcome string          `json:"outcome,omitempty"`
	Error   *SessionError   `json:"error,omitempty"`
}

func (c *Client) ListMessages(ctx context.Context, sessionID string, limit int) ([]Message, error) {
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
		Data []Message `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("decode opencode messages: %w", err)
	}
	return wrap.Data, nil
}

// ExtractLatestTurnReply walks newest-first messages from ListMessages and returns the concatenated
// assistant text from the most recent turn (stopping before the previous user prompt), plus any error.
func ExtractLatestTurnReply(descMsgs []Message) (text string, errMsg string, outcome string) {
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
			if len(chunks) > 0 || outcome != "" || errMsg != "" {
				goto done
			}
		}
	}
done:
	for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
		chunks[i], chunks[j] = chunks[j], chunks[i]
	}
	return strings.TrimSpace(strings.Join(chunks, "\n\n")), errMsg, outcome
}

// Event represents one parsed event frame from OpenCode v2's GET /api/event SSE stream.
type Event struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type EventStream struct {
	resp    *http.Response
	scanner *bufio.Scanner
}

func (s *EventStream) Close() error {
	if s == nil || s.resp == nil || s.resp.Body == nil {
		return nil
	}
	return s.resp.Body.Close()
}

// Next reads the next SSE event payload from OpenCode's /api/event stream.
func (s *EventStream) Next() (*Event, error) {
	var dataLines []string
	for s.scanner.Scan() {
		line := s.scanner.Text()
		if line == "" {
			if len(dataLines) == 0 {
				continue
			}
			payload := strings.Join(dataLines, "\n")
			dataLines = nil
			var ev Event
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
func (c *Client) SubscribeEvents(ctx context.Context) (*EventStream, error) {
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
func (c *Client) SubscribeEventTypes(ctx context.Context, types []string) (*EventStream, error) {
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
	return &EventStream{resp: resp, scanner: sc}, nil
}

// PermissionRequest mirrors OpenCode v2's Permission.Request payload.
type PermissionRequest struct {
	ID        string         `json:"id"`
	SessionID string         `json:"sessionID"`
	Action    string         `json:"action"`
	Resources []string       `json:"resources,omitempty"`
	Save      []string       `json:"save,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	Message   string         `json:"message,omitempty"`
}

// ExtractShellCommand returns the normalized shell command text across Resources and Metadata fields.
func (req PermissionRequest) ExtractShellCommand() string {
	var parts []string
	parts = append(parts, req.Resources...)
	if req.Metadata != nil {
		for _, k := range []string{"command", "cmd", "script"} {
			if v, ok := req.Metadata[k].(string); ok && strings.TrimSpace(v) != "" {
				parts = append(parts, v)
			}
		}
	}
	return strings.Join(parts, "\n")
}

// ListPendingPermissions queries GET /api/permission/request for pending approvals across all sessions.
func (c *Client) ListPendingPermissions(ctx context.Context) ([]PermissionRequest, error) {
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
		Data []PermissionRequest `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("decode opencode permissions: %w", err)
	}
	return wrap.Data, nil
}

// ReplyPermission answers a pending OpenCode v2 permission request (`decision`: "once" | "always" | "reject").
func (c *Client) ReplyPermission(ctx context.Context, sessionID, requestID, decision, message string) error {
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
func (c *Client) GenerateSessionText(ctx context.Context, sessionID, prompt string) (string, error) {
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

// FormOption mirrors OpenCode v2's Form.Option.
type FormOption struct {
	Value       string `json:"value"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// FormWhen mirrors OpenCode v2's Form.When visibility condition.
type FormWhen struct {
	Key   string `json:"key"`
	Op    string `json:"op"`
	Value any    `json:"value"`
}

// FormField mirrors OpenCode v2's Form.Field union (string, number, integer, boolean, multiselect, external).
type FormField struct {
	Key         string       `json:"key"`
	Type        string       `json:"type"`
	Title       string       `json:"title,omitempty"`
	Description string       `json:"description,omitempty"`
	Required    bool         `json:"required,omitempty"`
	Hidden      bool         `json:"hidden,omitempty"`
	When        []FormWhen   `json:"when,omitempty"`
	Format      string       `json:"format,omitempty"`
	MinLength   *int         `json:"minLength,omitempty"`
	MaxLength   *int         `json:"maxLength,omitempty"`
	Pattern     string       `json:"pattern,omitempty"`
	Placeholder string       `json:"placeholder,omitempty"`
	Default     any          `json:"default,omitempty"`
	Options     []FormOption `json:"options,omitempty"`
	Custom      bool         `json:"custom,omitempty"`
	Minimum     *float64     `json:"minimum,omitempty"`
	Maximum     *float64     `json:"maximum,omitempty"`
	MinItems    *int         `json:"minItems,omitempty"`
	MaxItems    *int         `json:"maxItems,omitempty"`
	URL         string       `json:"url,omitempty"`
}

// FormInfo mirrors OpenCode v2's Form.Info payload (used by the built-in question tool and MCP elicitations).
type FormInfo struct {
	ID        string         `json:"id"`
	SessionID string         `json:"sessionID"`
	Title     string         `json:"title"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	Fields    []FormField    `json:"fields"`
}

// ListSessionForms queries GET /api/session/{sessionID}/form for pending forms on a session.
func (c *Client) ListSessionForms(ctx context.Context, sessionID string) ([]FormInfo, error) {
	path := fmt.Sprintf("/api/session/%s/form", url.PathEscape(sessionID))
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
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
		return nil, fmt.Errorf("opencode list forms failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var wrap struct {
		Data []FormInfo `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return nil, fmt.Errorf("decode opencode forms: %w", err)
	}
	return wrap.Data, nil
}

// ErrInvalidFormAnswer is returned when OpenCode rejects a form answer with HTTP 400.
var ErrInvalidFormAnswer = fmt.Errorf("opencode invalid form answer")

// ReplyForm submits answers to a pending OpenCode v2 form (POST /api/session/{sessionID}/form/{formID}/reply).
func (c *Client) ReplyForm(ctx context.Context, sessionID, formID string, answer map[string]any) error {
	if answer == nil {
		answer = map[string]any{}
	}
	path := fmt.Sprintf("/api/session/%s/form/%s/reply", url.PathEscape(sessionID), url.PathEscape(formID))
	req, err := c.newRequest(ctx, http.MethodPost, path, map[string]any{
		"answer": answer,
	})
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode == http.StatusBadRequest {
		return fmt.Errorf("%w (HTTP 400): %s", ErrInvalidFormAnswer, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("opencode reply form failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

// CancelForm dismisses a pending OpenCode v2 form (DELETE /api/session/{sessionID}/form/{formID}).
// When message is non-empty, OpenCode returns it as tool feedback to the model instead of hard-aborting the turn.
func (c *Client) CancelForm(ctx context.Context, sessionID, formID, message string) error {
	path := fmt.Sprintf("/api/session/%s/form/%s", url.PathEscape(sessionID), url.PathEscape(formID))
	if trimmed := strings.TrimSpace(message); trimmed != "" {
		path += "?message=" + url.QueryEscape(trimmed)
	}
	req, err := c.newRequest(ctx, http.MethodDelete, path, nil)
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
		return fmt.Errorf("opencode cancel form failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}
