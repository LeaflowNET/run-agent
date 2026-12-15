package a2a

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/LeaflowNET/run-agent/internal/opencode"
)

func buildPermissionPromptSummary(req opencode.PermissionRequest, reason string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Approval required before executing %q", req.Action)
	if len(req.Resources) > 0 {
		fmt.Fprintf(&b, " on %s", strings.Join(req.Resources, ", "))
	}
	if cmd := req.ExtractShellCommand(); cmd != "" && (strings.EqualFold(req.Action, "shell") || strings.EqualFold(req.Action, "bash")) {
		if len(cmd) > 240 {
			cmd = cmd[:240] + "..."
		}
		fmt.Fprintf(&b, "\nCommand: %s", cmd)
	}
	if strings.TrimSpace(reason) != "" {
		fmt.Fprintf(&b, "\nReason: %s", strings.TrimSpace(reason))
	}
	fmt.Fprintf(&b, "\nReply to this task with \"once\", \"always\", or \"reject\" (or JSON {\"decision\":\"once\"|\"always\"|\"reject\",\"request_id\":%q}). Request ID: %s", req.ID, req.ID)
	return b.String()
}

type parsedPermissionReply struct {
	Decision  string // "once" | "always" | "reject"
	Message   string
	RequestID string
}

// parsePermissionResumeMessage parses an explicit approval/rejection decision from an A2A
// resume message. Strictly fail-closed: inspects ALL parts for conflicting decisions or
// mismatched request_ids, and accepts only exact whitelisted phrases for approvals (no trailing prose).
func parsePermissionResumeMessage(msg Message, frontReqID string, validPendingIDs map[string]struct{}) (parsedPermissionReply, error) {
	var found *parsedPermissionReply
	recordCandidate := func(cand parsedPermissionReply) error {
		if cand.RequestID != "" {
			if _, ok := validPendingIDs[cand.RequestID]; !ok {
				return fmt.Errorf("%w: request_id %q does not match any pending permission (front=%q)", errInvalidApprovalReply, cand.RequestID, frontReqID)
			}
		}
		if found != nil {
			if found.Decision != cand.Decision {
				return fmt.Errorf("%w: conflicting approval decisions across message parts", errInvalidApprovalReply)
			}
			if found.RequestID != "" && cand.RequestID != "" && found.RequestID != cand.RequestID {
				return fmt.Errorf("%w: conflicting request_id values across message parts", errInvalidApprovalReply)
			}
			if found.RequestID == "" {
				found.RequestID = cand.RequestID
			}
			if found.Message == "" {
				found.Message = cand.Message
			}
			return nil
		}
		cp := cand
		found = &cp
		return nil
	}

	// Pass 1: Structured JSON DataParts (inspect ALL parts for consistency).
	for _, p := range msg.Parts {
		obj, ok := p.Data.(map[string]any)
		if !ok || len(obj) == 0 {
			continue
		}
		cand, err := parseApprovalDataObject(obj)
		if err != nil {
			return parsedPermissionReply{}, err
		}
		if err := recordCandidate(cand); err != nil {
			return parsedPermissionReply{}, err
		}
	}

	// Pass 2: Plain TextParts (if present alongside DataPart, verify consistency; otherwise parse standalone).
	var textParts []string
	for _, p := range msg.Parts {
		if txt := strings.TrimSpace(p.TextValue()); txt != "" {
			textParts = append(textParts, txt)
		}
	}
	combined := strings.TrimSpace(strings.Join(textParts, " "))
	if combined != "" {
		if strings.HasPrefix(combined, "{") && strings.HasSuffix(combined, "}") {
			var obj map[string]any
			if json.Unmarshal([]byte(combined), &obj) == nil && len(obj) > 0 {
				cand, err := parseApprovalDataObject(obj)
				if err != nil {
					return parsedPermissionReply{}, err
				}
				if err := recordCandidate(cand); err != nil {
					return parsedPermissionReply{}, err
				}
			} else if found == nil {
				return parsedPermissionReply{}, fmt.Errorf("%w: invalid JSON approval payload", errInvalidApprovalReply)
			}
		} else {
			dec, note, matched := parseApprovalPhrase(combined)
			if matched {
				if err := recordCandidate(parsedPermissionReply{Decision: dec, Message: note}); err != nil {
					return parsedPermissionReply{}, err
				}
			} else if found == nil {
				return parsedPermissionReply{}, fmt.Errorf(
					"%w: task is waiting for permission approval (request_id=%s); reply with \"once\", \"always\", or \"reject\", or JSON {\"decision\":\"once\"|\"always\"|\"reject\",\"request_id\":%q}",
					errInvalidApprovalReply,
					frontReqID,
					frontReqID,
				)
			}
		}
	}

	if found == nil {
		return parsedPermissionReply{}, fmt.Errorf(
			"%w: task is waiting for permission approval (request_id=%s); reply with \"once\", \"always\", or \"reject\", or JSON {\"decision\":\"once\"|\"always\"|\"reject\",\"request_id\":%q}",
			errInvalidApprovalReply,
			frontReqID,
			frontReqID,
		)
	}
	return *found, nil
}

func parseApprovalDataObject(obj map[string]any) (parsedPermissionReply, error) {
	reqID := firstNonEmptyString(obj, "request_id", "requestId")
	note := firstNonEmptyString(obj, "message", "reason")
	if rawDec := firstNonEmptyString(obj, "decision", "reply", "action"); rawDec != "" {
		if dec, ok := normalizeApprovalToken(rawDec); ok {
			return parsedPermissionReply{Decision: dec, Message: note, RequestID: reqID}, nil
		}
		return parsedPermissionReply{}, fmt.Errorf("%w: invalid decision %q (expected once, always, or reject)", errInvalidApprovalReply, rawDec)
	}
	for _, boolKey := range []string{"approve", "approved", "allow"} {
		if v, exists := obj[boolKey]; exists {
			if b, isBool := v.(bool); isBool {
				if !b {
					return parsedPermissionReply{Decision: "reject", Message: note, RequestID: reqID}, nil
				}
				if always, ok := obj["always"].(bool); ok && always {
					return parsedPermissionReply{Decision: "always", Message: note, RequestID: reqID}, nil
				}
				return parsedPermissionReply{Decision: "once", Message: note, RequestID: reqID}, nil
			}
		}
	}
	return parsedPermissionReply{}, fmt.Errorf("%w: data part missing decision or approve field", errInvalidApprovalReply)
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
	cleaned := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(raw), ".!。！"))
	switch strings.ToLower(cleaned) {
	case "always", "allow_always", "allow-always", "allow always", "always allow", "总是允许", "永久允许":
		return "always", true
	case "once", "allow", "allow_once", "allow-once", "allow once", "approve", "approved", "yes", "yes, go ahead", "go ahead", "y", "ok", "proceed", "confirm", "允许", "同意", "批准", "确认", "继续", "好", "可以":
		return "once", true
	case "reject", "rejected", "deny", "denied", "no", "n", "decline", "refuse", "block", "拒绝", "不允许", "不同意", "取消":
		return "reject", true
	default:
		return "", false
	}
}

// parseApprovalPhrase enforces strict fail-closed parsing:
// - Approvals ("once" / "always") require an exact whitelisted short phrase (ZERO arbitrary trailing prose).
// - Rejections ("reject" / "deny" / "no" / "拒绝") may include an optional reason note after a delimiter.
func parseApprovalPhrase(raw string) (decision, note string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if dec, matched := normalizeApprovalToken(lower); matched {
		return dec, "", true
	}

	rejectPrefixes := []string{
		"reject", "deny", "decline", "refuse", "no", "拒绝", "不允许", "不同意",
	}
	for _, prefix := range rejectPrefixes {
		if !strings.HasPrefix(lower, prefix) {
			continue
		}
		rest := lower[len(prefix):]
		if rest == "" {
			return "reject", "", true
		}
		first := rest[0]
		if first == ' ' || first == ',' || first == ':' || first == ';' || first == '.' || first == '!' || first == '-' ||
			strings.HasPrefix(rest, "，") || strings.HasPrefix(rest, "：") || strings.HasPrefix(rest, "。") || strings.HasPrefix(rest, "！") {
			cleanedNote := strings.TrimSpace(strings.TrimLeft(rest, " ,:;.-!，：。！"))
			return "reject", cleanedNote, true
		}
	}
	return "", "", false
}
