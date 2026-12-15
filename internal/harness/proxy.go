// Package harness implements the authenticated `/harness/*` and `/opencode/*` reverse proxy
// to the loopback OpenCode v2 server with strict `/data` workspace jailing and policy guardrails.
package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/LeaflowNET/run-agent/internal/auth"
	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/opencode"
)

const maxInspectedProxyBodyBytes = 2 << 20

var (
	errProxyBodyTooLarge = errors.New("request body exceeds 2 MiB inspection limit")
	errProxyInvalidJSON  = errors.New("invalid JSON request body")
)

var inspectedPathKeys = map[string]struct{}{
	"directory":   {},
	"dir":         {},
	"path":        {},
	"filepath":    {},
	"file_path":   {},
	"file":        {},
	"subpath":     {},
	"uri":         {},
	"cwd":         {},
	"workdir":     {},
	"root":        {},
	"source":      {},
	"target":      {},
	"destination": {},
	"from":        {},
	"to":          {},
}

// Proxy reverse-proxies authenticated `/harness/*` and `/opencode/*` HTTP & SSE requests
// to local OpenCode v2 while enforcing permissions_mode guardrails and `/data` path jailing.
type Proxy struct {
	config   *config.Reloader
	auth     *auth.Authenticator
	opencode *opencode.Client
}

func NewProxy(reloader *config.Reloader, authenticator *auth.Authenticator, oc *opencode.Client) *Proxy {
	return &Proxy{
		config:   reloader,
		auth:     authenticator,
		opencode: oc,
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	snap := p.config.Snapshot()
	if snap == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if _, status, msg := p.auth.Authenticate(r, auth.ScopeAgentAdmin); status != 0 {
		p.auth.WriteError(w, r, status, msg)
		return
	}
	cfg := snap.Config

	subpath := r.URL.Path
	switch {
	case strings.HasPrefix(subpath, "/opencode"):
		subpath = strings.TrimPrefix(subpath, "/opencode")
	default:
		subpath = strings.TrimPrefix(subpath, "/harness")
	}
	if subpath == "" {
		subpath = "/"
	}
	if !strings.HasPrefix(subpath, "/") {
		subpath = "/" + subpath
	}
	cleanSubpath := filepath.Clean(subpath)

	// 1. Block platform-managed config/credential/automation/MCP mutations and restricted shell/PTY/FS endpoints.
	if err := enforceHarnessEndpointPolicy(r.Method, cleanSubpath, cfg.PermissionsMode); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": map[string]string{
				"code":    "FORBIDDEN_ENDPOINT",
				"message": err.Error(),
			},
		})
		return
	}

	// 2. Enforce strict `/data` workspace jail & policy checks on headers, query params, URL path segments, and JSON bodies.
	if err := validateDirectoryJail(r, cleanSubpath, cfg.PermissionsMode, cfg.DataRootDir, cfg.DefaultWorkspaceDir); err != nil {
		status := http.StatusForbidden
		code := "FORBIDDEN_DIRECTORY"
		if errors.Is(err, errProxyBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
			code = "PAYLOAD_TOO_LARGE"
		} else if errors.Is(err, errProxyInvalidJSON) {
			status = http.StatusBadRequest
			code = "INVALID_JSON"
		}
		writeJSON(w, status, map[string]any{
			"error": map[string]string{
				"code":    code,
				"message": err.Error(),
			},
		})
		return
	}

	target, err := url.Parse(p.opencode.BaseURL())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid OpenCode harness upstream url"})
		return
	}

	upstreamPath := "/api" + subpath
	if subpath == "/" {
		upstreamPath = "/api"
	}

	rp := &httputil.ReverseProxy{
		FlushInterval: -1, // Zero-buffering flush for SSE streams.
		Director: func(outReq *http.Request) {
			outReq.URL.Scheme = target.Scheme
			outReq.URL.Host = target.Host
			outReq.URL.Path = upstreamPath
			outReq.URL.RawPath = ""
			outReq.URL.RawQuery = r.URL.RawQuery
			outReq.Host = target.Host

			var chosenDir string
			for _, hdr := range []string{"X-Agent-Directory", "X-Workspace-Directory", "X-OpenCode-Directory"} {
				if vals := outReq.Header.Values(hdr); len(vals) > 0 && chosenDir == "" {
					if decoded, err := decodeAndCanonicalizeDir(vals[0], cfg.DefaultWorkspaceDir); err == nil {
						chosenDir = decoded
					}
				}
				outReq.Header.Del(hdr)
			}
			if chosenDir != "" {
				outReq.Header.Set("X-OpenCode-Directory", chosenDir)
			}
			outReq.Header.Del("Authorization")
			if hdr := p.opencode.AuthHeader(); hdr != "" {
				outReq.Header.Set("Authorization", hdr)
			}
			// Strip browser cross-site / CSRF fetch metadata, cookies, and external forwarded host headers
			// before proxying to loopback OpenCode (:4096).
			for _, hdr := range []string{
				"Origin",
				"Referer",
				"Cookie",
				"Sec-Fetch-Site",
				"Sec-Fetch-Mode",
				"Sec-Fetch-Dest",
				"Sec-Fetch-User",
				"X-Forwarded-Host",
				"X-Forwarded-Proto",
				"Forwarded",
			} {
				outReq.Header.Del(hdr)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// Keep shim's corsMiddleware as the sole authoritative CORS response writer.
			resp.Header.Del("Access-Control-Allow-Origin")
			resp.Header.Del("Access-Control-Allow-Methods")
			resp.Header.Del("Access-Control-Allow-Headers")
			resp.Header.Del("Access-Control-Allow-Credentials")
			resp.Header.Del("Access-Control-Max-Age")
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			writeJSON(rw, http.StatusBadGateway, map[string]any{
				"error": map[string]string{
					"code":    "AGENT_HARNESS_ERROR",
					"message": "OpenCode harness upstream unavailable",
				},
			})
		},
	}
	rp.ServeHTTP(w, r)
}

func isMutationMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func isAllowedMCPLifecycleAction(method, lowCleanSubpath string) bool {
	if method != http.MethodPost {
		return false
	}
	for _, prefix := range []string{"/experimental/mcp/", "/mcp/"} {
		if !strings.HasPrefix(lowCleanSubpath, prefix) {
			continue
		}
		rest := strings.TrimPrefix(lowCleanSubpath, prefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && parts[0] != "" && (parts[1] == "connect" || parts[1] == "disconnect") {
			return true
		}
	}
	return false
}

func enforceHarnessEndpointPolicy(method, cleanSubpath, permissionsMode string) error {
	low := strings.ToLower(cleanSubpath)
	mutating := isMutationMethod(method)

	if low == "/credential" || strings.HasPrefix(low, "/credential/") ||
		low == "/experimental/credential" || strings.HasPrefix(low, "/experimental/credential/") {
		return fmt.Errorf("harness credential endpoints are managed through the control plane API")
	}

	if mutating {
		if isAllowedMCPLifecycleAction(method, low) {
			return nil
		}
		if low == "/config" || strings.HasPrefix(low, "/config/") ||
			low == "/experimental/config" || strings.HasPrefix(low, "/experimental/config/") ||
			low == "/mcp" || strings.HasPrefix(low, "/mcp/") ||
			low == "/experimental/mcp" || strings.HasPrefix(low, "/experimental/mcp/") ||
			low == "/automation" || strings.HasPrefix(low, "/automation/") ||
			low == "/experimental/automation" || strings.HasPrefix(low, "/experimental/automation/") ||
			low == "/permission/saved" || strings.HasPrefix(low, "/permission/saved/") ||
			strings.HasSuffix(low, "/environment") {
			return fmt.Errorf("harness configuration, MCP, automations, and saved permissions must be managed through the control plane API")
		}
	}

	if permissionsMode != "" && permissionsMode != "autonomous" {
		if low == "/pty" || strings.HasPrefix(low, "/pty/") ||
			low == "/experimental/pty" || strings.HasPrefix(low, "/experimental/pty/") ||
			low == "/experimental/persistent-pty" || strings.HasPrefix(low, "/experimental/persistent-pty/") ||
			strings.HasSuffix(low, "/shell") || strings.Contains(low, "/shell/") ||
			strings.HasSuffix(low, "/terminal") || strings.Contains(low, "/terminal/") {
			return fmt.Errorf("interactive shell/PTY endpoints are disabled under permissions_mode=%s", permissionsMode)
		}
	}

	if permissionsMode == "read_only" && mutating {
		if strings.HasPrefix(low, "/fs/") || strings.HasPrefix(low, "/experimental/fs/") {
			return fmt.Errorf("filesystem write endpoints are disabled under permissions_mode=read_only")
		}
	}

	return nil
}

func decodeAndCanonicalizeDir(rawVal, defaultWorkspace string) (string, error) {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		return "", nil
	}
	if strings.ContainsRune(val, 0) {
		return "", fmt.Errorf("invalid NUL byte in path")
	}
	low := strings.ToLower(val)
	if strings.Contains(low, "%25") || strings.Contains(low, "%2e") || strings.Contains(low, "%5c") {
		return "", fmt.Errorf("encoded path traversal sequence rejected")
	}
	decoded := val
	if unescaped, err := url.PathUnescape(val); err == nil {
		decoded = unescaped
	}
	if strings.ContainsRune(decoded, 0) {
		return "", fmt.Errorf("invalid NUL byte in decoded path")
	}
	if strings.HasPrefix(strings.ToLower(decoded), "file://") {
		u, err := url.Parse(decoded)
		if err != nil {
			return "", fmt.Errorf("invalid file URI %q", rawVal)
		}
		decoded = u.Path
	}
	candidate := decoded
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(defaultWorkspace, candidate)
	}
	return config.ResolveCanonicalPath(candidate)
}

func checkJailedPath(rawVal, dataRoot, defaultWorkspace string, blockProtectedConfig bool) error {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		return nil
	}
	low := strings.ToLower(val)
	if strings.HasPrefix(low, "data:") || strings.HasPrefix(low, "media:") ||
		strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return nil
	}
	canonical, err := decodeAndCanonicalizeDir(val, defaultWorkspace)
	if err != nil {
		return err
	}
	if !config.IsPathWithinRoot(canonical, dataRoot) {
		return fmt.Errorf("requested path %q must be inside %s", rawVal, dataRoot)
	}
	if config.IsProtectedShimStatePath(canonical) {
		return fmt.Errorf("access to internal platform state path %q is not permitted", rawVal)
	}
	if blockProtectedConfig && config.IsProtectedOpenCodeConfigPath(canonical) {
		return fmt.Errorf("modifying OpenCode harness config file %q is not permitted", rawVal)
	}
	return nil
}

func validateDirectoryJail(r *http.Request, cleanSubpath, permissionsMode, dataRoot, defaultWorkspace string) error {
	lowPath := strings.ToLower(cleanSubpath)
	mutating := isMutationMethod(r.Method)
	isFSWrite := mutating && (strings.HasPrefix(lowPath, "/fs/") || strings.HasPrefix(lowPath, "/experimental/fs/"))
	isSessionMutation := mutating && (lowPath == "/session" || strings.HasPrefix(lowPath, "/session/")) &&
		permissionsMode != "" && permissionsMode != "autonomous"

	for _, hdr := range []string{"X-Agent-Directory", "X-Workspace-Directory", "X-OpenCode-Directory"} {
		for _, dir := range r.Header.Values(hdr) {
			if err := checkJailedPath(dir, dataRoot, defaultWorkspace, false); err != nil {
				return err
			}
		}
	}

	for _, prefix := range []string{"/fs/read/", "/experimental/fs/read/"} {
		if strings.HasPrefix(lowPath, prefix) {
			seg := cleanSubpath[len(prefix):]
			if seg != "" {
				if err := checkJailedPath("/"+strings.TrimLeft(seg, "/"), dataRoot, defaultWorkspace, false); err != nil {
					return err
				}
			}
		}
	}

	q := r.URL.Query()
	for k, vals := range q {
		lk := strings.ToLower(strings.TrimSpace(k))
		_, isPathKey := inspectedPathKeys[lk]
		if !isPathKey && !strings.Contains(lk, "directory") && !strings.Contains(lk, "path") {
			continue
		}
		for _, val := range vals {
			if err := checkJailedPath(val, dataRoot, defaultWorkspace, isFSWrite); err != nil {
				return err
			}
		}
	}

	if r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodGet && r.Method != http.MethodHead {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		isJSON := ct == "" || strings.Contains(ct, "json")
		if isJSON {
			raw, err := io.ReadAll(io.LimitReader(r.Body, maxInspectedProxyBodyBytes+1))
			if err != nil {
				return fmt.Errorf("read request body: %w", err)
			}
			if len(raw) > maxInspectedProxyBodyBytes {
				return errProxyBodyTooLarge
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
			if len(bytes.TrimSpace(raw)) > 0 {
				var parsed any
				if err := json.Unmarshal(raw, &parsed); err != nil {
					if strings.Contains(ct, "json") {
						return fmt.Errorf("%w: %v", errProxyInvalidJSON, err)
					}
					return nil
				}
				if isSessionMutation {
					if m, ok := parsed.(map[string]any); ok {
						if _, hasPerms := m["permissions"]; hasPerms {
							return fmt.Errorf("overriding session permissions via harness proxy is forbidden under permissions_mode=%s", permissionsMode)
						}
					}
				}
				if err := walkAndValidateJSONPaths(parsed, dataRoot, defaultWorkspace, isFSWrite); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func walkAndValidateJSONPaths(node any, dataRoot, defaultWorkspace string, blockProtectedConfig bool) error {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			lk := strings.ToLower(strings.TrimSpace(k))
			if strVal, ok := val.(string); ok {
				if _, isPathKey := inspectedPathKeys[lk]; isPathKey {
					if err := checkJailedPath(strVal, dataRoot, defaultWorkspace, blockProtectedConfig); err != nil {
						return err
					}
				}
			} else {
				if err := walkAndValidateJSONPaths(val, dataRoot, defaultWorkspace, blockProtectedConfig); err != nil {
					return err
				}
			}
		}
	case []any:
		for _, item := range v {
			if err := walkAndValidateJSONPaths(item, dataRoot, defaultWorkspace, blockProtectedConfig); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
