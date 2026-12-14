package agentshim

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

	"github.com/LeaflowNET/run-agent/internal/agenttoken"
)

const maxInspectedProxyBodyBytes = 2 << 20

var errProxyBodyTooLarge = errors.New("request body exceeds 2 MiB inspection limit")

var inspectedPathKeys = map[string]struct{}{
	"directory":   {},
	"path":        {},
	"filepath":    {},
	"file_path":   {},
	"cwd":         {},
	"workdir":     {},
	"root":        {},
	"source":      {},
	"target":      {},
	"destination": {},
	"from":        {},
	"to":          {},
}

// handleRuntimeProxy reverse-proxies authenticated `/runtime/*` traffic to the local runtime's
// `/api/*` HTTP & SSE surface while strictly jailing all requested directories under `/data`
// and enforcing permissions_mode guardrails on interactive PTY / config mutation endpoints.
func (s *Server) handleRuntimeProxy(w http.ResponseWriter, r *http.Request) {
	st := s.config.State()
	if st == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent shim not configured"})
		return
	}
	if _, status, msg := s.authenticate(r, agenttoken.ScopeAgentAdmin); status != 0 {
		writeAuthError(w, status, msg)
		return
	}

	subpath := r.URL.Path
	switch {
	case strings.HasPrefix(subpath, "/opencode"):
		subpath = strings.TrimPrefix(subpath, "/opencode")
	default:
		subpath = strings.TrimPrefix(subpath, "/runtime")
	}
	if subpath == "" {
		subpath = "/"
	}
	if !strings.HasPrefix(subpath, "/") {
		subpath = "/" + subpath
	}
	cleanSubpath := filepath.Clean(subpath)

	// Block runtime config mutation and (when non-autonomous) interactive PTY/shell endpoints.
	if err := enforceRuntimeEndpointPolicy(r.Method, cleanSubpath, st.cfg.PermissionsMode); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": map[string]string{
				"code":    "FORBIDDEN_ENDPOINT",
				"message": err.Error(),
			},
		})
		return
	}

	// Enforce strict `/data` workspace jail on all headers, query params, and JSON body path fields.
	if err := validateDirectoryJail(r, st.cfg.DataRootDir, st.cfg.DefaultWorkspaceDir); err != nil {
		status := http.StatusForbidden
		code := "FORBIDDEN_DIRECTORY"
		if errors.Is(err, errProxyBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
			code = "PAYLOAD_TOO_LARGE"
		}
		writeJSON(w, status, map[string]any{
			"error": map[string]string{
				"code":    code,
				"message": err.Error(),
			},
		})
		return
	}

	target, err := url.Parse(s.opencode.BaseURL())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid agent runtime upstream url"})
		return
	}

	upstreamPath := "/api" + subpath
	if subpath == "/" {
		upstreamPath = "/api"
	}

	proxy := &httputil.ReverseProxy{
		FlushInterval: -1, // Zero-buffering flush for SSE streams.
		Director: func(outReq *http.Request) {
			outReq.URL.Scheme = target.Scheme
			outReq.URL.Host = target.Host
			outReq.URL.Path = upstreamPath
			outReq.URL.RawPath = ""
			outReq.URL.RawQuery = r.URL.RawQuery
			outReq.Host = target.Host

			// Normalize all external directory headers into a single vetted upstream header.
			var chosenDir string
			for _, hdr := range []string{"X-Agent-Directory", "X-Workspace-Directory", "X-OpenCode-Directory"} {
				if vals := outReq.Header.Values(hdr); len(vals) > 0 && chosenDir == "" {
					chosenDir = strings.TrimSpace(vals[0])
				}
				outReq.Header.Del(hdr)
			}
			if chosenDir != "" {
				outReq.Header.Set("X-OpenCode-Directory", chosenDir)
			}
			outReq.Header.Del("Authorization")
			if auth := s.opencode.AuthHeader(); auth != "" {
				outReq.Header.Set("Authorization", auth)
			}
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			writeJSON(rw, http.StatusBadGateway, map[string]any{
				"error": map[string]string{
					"code":    "AGENT_RUNTIME_ERROR",
					"message": "agent runtime upstream unavailable",
				},
			})
		},
	}
	proxy.ServeHTTP(w, r)
}

func enforceRuntimeEndpointPolicy(method, cleanSubpath, permissionsMode string) error {
	low := strings.ToLower(cleanSubpath)
	// Never allow runtime clients to patch global platform-managed config via proxy.
	if (method == http.MethodPatch || method == http.MethodPut || method == http.MethodPost || method == http.MethodDelete) &&
		(low == "/config" || strings.HasPrefix(low, "/config/") || low == "/experimental/config" || strings.HasPrefix(low, "/experimental/config/")) {
		return fmt.Errorf("runtime configuration must be updated through the control plane API")
	}
	// Block PTY and shell execution endpoints when permissions_mode is restricted.
	if permissionsMode != "" && permissionsMode != "autonomous" {
		if low == "/pty" || strings.HasPrefix(low, "/pty/") ||
			strings.HasPrefix(low, "/experimental/pty") ||
			strings.HasSuffix(low, "/shell") {
			return fmt.Errorf("interactive shell/PTY endpoints are disabled under permissions_mode=%s", permissionsMode)
		}
	}
	return nil
}

func checkJailedPath(rawVal, dataRoot, defaultWorkspace string) error {
	val := strings.TrimSpace(rawVal)
	if val == "" {
		return nil
	}
	if strings.ContainsRune(val, 0) {
		return fmt.Errorf("invalid NUL byte in path")
	}
	// Decode percent-encoding once (and reject double-encoded traversal attempts).
	decoded := val
	if unescaped, err := url.PathUnescape(val); err == nil {
		decoded = unescaped
	}
	if strings.Contains(strings.ToLower(val), "%2e") || strings.Contains(strings.ToLower(val), "%2f") || strings.Contains(strings.ToLower(val), "%5c") {
		return fmt.Errorf("encoded path traversal sequence rejected")
	}
	if strings.HasPrefix(strings.ToLower(decoded), "file://") {
		if u, err := url.Parse(decoded); err == nil {
			decoded = u.Path
		}
	}
	candidate := decoded
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(defaultWorkspace, candidate)
	}
	if !isPathWithinRoot(candidate, dataRoot) {
		return fmt.Errorf("requested path %q must be inside %s", rawVal, dataRoot)
	}
	return nil
}

func validateDirectoryJail(r *http.Request, dataRoot, defaultWorkspace string) error {
	// 1. Validate EVERY value of all directory headers (prevents multi-header smuggling).
	for _, hdr := range []string{"X-Agent-Directory", "X-Workspace-Directory", "X-OpenCode-Directory"} {
		for _, dir := range r.Header.Values(hdr) {
			if err := checkJailedPath(dir, dataRoot, defaultWorkspace); err != nil {
				return err
			}
		}
	}

	// 2. Validate ALL path/directory query parameters (both absolute and relative).
	q := r.URL.Query()
	for k, vals := range q {
		lk := strings.ToLower(strings.TrimSpace(k))
		_, isPathKey := inspectedPathKeys[lk]
		if !isPathKey && !strings.Contains(lk, "directory") && !strings.Contains(lk, "path") {
			continue
		}
		for _, val := range vals {
			if err := checkJailedPath(val, dataRoot, defaultWorkspace); err != nil {
				return err
			}
		}
	}

	// 3. Fail-closed recursive JSON inspection across all methods that carry a body.
	if r.Body != nil && r.Body != http.NoBody && r.Method != http.MethodGet && r.Method != http.MethodHead {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if ct == "" || strings.Contains(ct, "json") {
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
				if json.Unmarshal(raw, &parsed) == nil {
					if err := walkAndValidateJSONPaths(parsed, dataRoot, defaultWorkspace); err != nil {
						return err
					}
				}
			}
		}
	}

	return nil
}

func walkAndValidateJSONPaths(node any, dataRoot, defaultWorkspace string) error {
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			lk := strings.ToLower(strings.TrimSpace(k))
			if strVal, ok := val.(string); ok {
				if _, isPathKey := inspectedPathKeys[lk]; isPathKey {
					if err := checkJailedPath(strVal, dataRoot, defaultWorkspace); err != nil {
						return err
					}
				}
			} else {
				if err := walkAndValidateJSONPaths(val, dataRoot, defaultWorkspace); err != nil {
					return err
				}
			}
		}
	case []any:
		for _, item := range v {
			if err := walkAndValidateJSONPaths(item, dataRoot, defaultWorkspace); err != nil {
				return err
			}
		}
	}
	return nil
}
