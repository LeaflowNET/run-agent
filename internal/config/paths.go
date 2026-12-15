package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxSymlinkHops = 40

var safeSegmentRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// SanitizePathSegment replaces unsafe characters in a single filename/directory segment.
func SanitizePathSegment(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	s = safeSegmentRE.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._-")
	if s == "" || s == "." || s == ".." {
		return fallback
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// IsProtectedShimStatePath reports whether candidate targets internal shim state under `.leaflow`.
func IsProtectedShimStatePath(candidate string) bool {
	clean := strings.ToLower(filepath.ToSlash(filepath.Clean(candidate)))
	return strings.Contains(clean, "/.leaflow/") || strings.HasSuffix(clean, "/.leaflow")
}

// IsProtectedOpenCodeConfigPath reports whether candidate targets platform-managed config files
// or internal shim state that untrusted callers and agents must not mutate.
func IsProtectedOpenCodeConfigPath(candidate string) bool {
	clean := strings.ToLower(filepath.ToSlash(filepath.Clean(candidate)))
	base := filepath.Base(clean)
	if base == "opencode.json" || base == "opencode.jsonc" {
		return true
	}
	if strings.Contains(clean, "/.opencode/") || strings.HasSuffix(clean, "/.opencode") {
		return true
	}
	if IsProtectedShimStatePath(clean) {
		return true
	}
	if strings.HasPrefix(clean, "/etc/opencode") || strings.HasPrefix(clean, "/etc/leaflow-agent") {
		return true
	}
	return false
}

// ResolveCanonicalPath walks upward to the deepest existing ancestor, runs filepath.EvalSymlinks
// on that ancestor, explicitly resolves dangling symlinks via os.Lstat/os.Readlink, and rejoins
// any non-existent trailing segments so symlink escapes (including dangling symlinks) cannot bypass jail.
func ResolveCanonicalPath(p string) (string, error) {
	return resolveCanonicalPathHops(p, 0)
}

func resolveCanonicalPathHops(p string, hops int) (string, error) {
	if hops > maxSymlinkHops {
		return "", fmt.Errorf("too many symlink hops")
	}
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("path must be absolute")
	}
	var tail []string
	cur := cleaned
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		// Detect dangling symlinks: EvalSymlinks returns ENOENT when the symlink itself exists
		// but its target does not yet exist. Follow the link explicitly so writes through
		// a dangling symlink pointing outside /data are caught by the jail.
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			linkTarget, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(linkTarget) {
				linkTarget = filepath.Join(filepath.Dir(cur), linkTarget)
			}
			for i := len(tail) - 1; i >= 0; i-- {
				linkTarget = filepath.Join(linkTarget, tail[i])
			}
			return resolveCanonicalPathHops(linkTarget, hops+1)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// IsPathWithinRoot validates that candidate (including any symlink targets) is strictly equal to or inside root.
func IsPathWithinRoot(candidate, root string) bool {
	if strings.ContainsRune(candidate, 0) || strings.ContainsRune(root, 0) {
		return false
	}
	cand, err := ResolveCanonicalPath(candidate)
	if err != nil {
		return false
	}
	base, err := ResolveCanonicalPath(root)
	if err != nil {
		return false
	}
	if cand == base {
		return true
	}
	if !strings.HasSuffix(base, string(filepath.Separator)) {
		base += string(filepath.Separator)
	}
	return strings.HasPrefix(cand, base)
}
