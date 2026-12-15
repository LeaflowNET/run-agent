package guard

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/LeaflowNET/run-agent/internal/config"
	"github.com/LeaflowNET/run-agent/internal/opencode"
)

var (
	denyShellPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)/etc/(leaflow-agent|opencode)`),
		regexp.MustCompile(`(?i)(^|[/\s"'])\.leaflow(/|\s|$|["'])`),
		regexp.MustCompile(`(?i)(opencode_server_password|leaflow_opencode_password)`),
		regexp.MustCompile(`(?i)/proc/(self|[0-9]+)/environ`),
		regexp.MustCompile(`(?i)(169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal)`),
		regexp.MustCompile(`(?i)(127\.0\.0\.1|localhost|\[::1\]):4096\b`),
		regexp.MustCompile(`(?i)\brm\b[^\n]*(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r|--recursive\s+--force|--force\s+--recursive)[^\n]*(\s+/($|\s)|\s+/\*|\s+/data/?($|\s)|\s+\$home/?($|\s))`),
		regexp.MustCompile(`(?i)\bmkfs(\.[a-z0-9]+)?\b`),
		regexp.MustCompile(`:\(\)\s*\{.*\|.*&\s*\}`),
	}
	escalateShellPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?|node)\b`),
		regexp.MustCompile(`(?i)\bdd\s+if=`),
		regexp.MustCompile(`(?i)\b(chmod\s+-?r?\s*777|chown\s+-?r?\s*root)\s+/`),
		regexp.MustCompile(`(?i)\bgit\s+push\b.*(--force|-f)\b`),
		regexp.MustCompile(`(?i)\b(printenv|env)\b`),
		regexp.MustCompile(`(?i)\b(eval|base64)\b`),
		regexp.MustCompile(`(?i)\b(sh|bash|zsh|dash)\s+-c\b`),
		regexp.MustCompile(`(?i)\b(python3?\s+-c|node\s+-e)\b`),
	}
)

func resolveGuardrailPath(raw, defaultWorkspace string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !filepath.IsAbs(trimmed) {
		trimmed = filepath.Join(defaultWorkspace, trimmed)
	}
	if canon, err := config.ResolveCanonicalPath(trimmed); err == nil {
		return canon
	}
	return filepath.Clean(trimmed)
}

func isSensitiveSystemPath(p string) bool {
	clean := strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
	return clean == "/etc/leaflow-agent" || strings.HasPrefix(clean, "/etc/leaflow-agent/") ||
		clean == "/etc/opencode" || strings.HasPrefix(clean, "/etc/opencode/") ||
		clean == "/proc" || strings.HasPrefix(clean, "/proc/") ||
		config.IsProtectedShimStatePath(clean)
}

// evaluateHardGuardrails applies deterministic, non-bypassable safety policies before any LLM call.
func evaluateHardGuardrails(cfg config.ShimConfig, req opencode.PermissionRequest) (decision, reason string, matched bool) {
	if req.Metadata != nil {
		if required, ok := req.Metadata["required"].(bool); ok && required {
			return "escalate", "policy requires explicit manual approval", true
		}
		if rsn, ok := req.Metadata["reason"].(string); ok && strings.TrimSpace(rsn) != "" {
			return "escalate", "shell command could not be statically parsed; requires manual approval", true
		}
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	dataRoot := strings.TrimSpace(cfg.DataRootDir)
	if dataRoot == "" {
		dataRoot = config.DefaultDataRootDir
	}
	defaultWorkspace := strings.TrimSpace(cfg.DefaultWorkspaceDir)
	if defaultWorkspace == "" {
		defaultWorkspace = filepath.Join(dataRoot, "workspace")
	}

	// Block file writes outside /data and writes targeting OpenCode managed/workspace config or .leaflow state.
	if action == "edit" || action == "write" || action == "patch" || action == "apply_patch" {
		for _, res := range req.Resources {
			resolved := resolveGuardrailPath(res, defaultWorkspace)
			if resolved == "" {
				continue
			}
			if !config.IsPathWithinRoot(resolved, dataRoot) {
				return "deny", fmt.Sprintf("path %q is outside persistent workspace root %s", res, dataRoot), true
			}
			if config.IsProtectedOpenCodeConfigPath(resolved) {
				return "deny", fmt.Sprintf("modifying runtime config file %q is blocked by safety guardrail", res), true
			}
		}
	}

	// Block reads or external_directory access into sensitive platform config, .leaflow state, or /proc.
	if action == "read" || action == "external_directory" {
		for _, res := range req.Resources {
			resolved := resolveGuardrailPath(res, defaultWorkspace)
			if resolved == "" {
				continue
			}
			if isSensitiveSystemPath(resolved) {
				return "deny", fmt.Sprintf("access to protected system path %q is blocked by safety guardrail", res), true
			}
			if action == "external_directory" && !config.IsPathWithinRoot(resolved, dataRoot) {
				return "deny", fmt.Sprintf("external directory %q is outside persistent workspace root %s", res, dataRoot), true
			}
		}
	}

	// Inspect shell commands deterministically before involving the LLM reviewer.
	if action == "shell" || action == "bash" {
		cmdText := req.ExtractShellCommand()
		for _, re := range denyShellPatterns {
			if re.MatchString(cmdText) {
				return "deny", "blocked destructive or credential-access shell command by safety guardrail", true
			}
		}
		for _, re := range escalateShellPatterns {
			if re.MatchString(cmdText) {
				return "escalate", "high-risk or dynamic shell pattern requires manual approval", true
			}
		}
	}

	return "", "", false
}
