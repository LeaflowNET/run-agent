package a2a

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/LeaflowNET/run-agent/internal/opencode"
)

type parsedFormReply struct {
	FormID        string
	Cancel        bool
	CancelMessage string
	Answer        map[string]any
}

func visibleFormFields(form opencode.FormInfo) []opencode.FormField {
	var out []opencode.FormField
	for _, f := range form.Fields {
		if !f.Hidden {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return form.Fields
	}
	return out
}

func buildFormPromptSummary(form opencode.FormInfo) string {
	fields := visibleFormFields(form)
	var b strings.Builder

	if len(fields) == 1 {
		f := fields[0]
		header := strings.TrimSpace(f.Title)
		desc := strings.TrimSpace(f.Description)
		switch {
		case header != "" && desc != "" && !strings.EqualFold(header, desc):
			fmt.Fprintf(&b, "%s: %s", header, desc)
		case desc != "":
			b.WriteString(desc)
		case header != "":
			b.WriteString(header)
		case strings.TrimSpace(form.Title) != "":
			b.WriteString(strings.TrimSpace(form.Title))
		default:
			b.WriteString("Additional input required")
		}

		if f.Type == "external" && strings.TrimSpace(f.URL) != "" {
			fmt.Fprintf(&b, "\nURL: %s", strings.TrimSpace(f.URL))
			b.WriteString("\nReply \"ok\" after completing.")
			return b.String()
		}

		if len(f.Options) > 0 {
			for i, opt := range f.Options {
				label := strings.TrimSpace(opt.Label)
				if label == "" {
					label = opt.Value
				}
				if strings.TrimSpace(opt.Description) != "" {
					fmt.Fprintf(&b, "\n%d. %s — %s", i+1, label, strings.TrimSpace(opt.Description))
				} else {
					fmt.Fprintf(&b, "\n%d. %s", i+1, label)
				}
			}
			switch {
			case f.Type == "multiselect":
				if f.Custom {
					fmt.Fprintf(&b, "\nReply with option numbers/labels separated by commas (e.g. \"1, 2\"), or custom text.")
				} else {
					fmt.Fprintf(&b, "\nReply with option numbers/labels separated by commas (e.g. \"1, 2\").")
				}
			case f.Custom:
				fmt.Fprintf(&b, "\nReply with an option number (1-%d), option text, or your own answer.", len(f.Options))
			default:
				fmt.Fprintf(&b, "\nReply with an option number (1-%d) or option text.", len(f.Options))
			}
		} else {
			b.WriteString("\nReply directly with your answer.")
		}
		return b.String()
	}

	title := strings.TrimSpace(form.Title)
	if title == "" {
		title = "Questions"
	}
	b.WriteString(title)
	for i, f := range fields {
		header := strings.TrimSpace(f.Title)
		desc := strings.TrimSpace(f.Description)
		switch {
		case header != "" && desc != "" && !strings.EqualFold(header, desc):
			fmt.Fprintf(&b, "\n[%d] %s: %s", i+1, header, desc)
		case desc != "":
			fmt.Fprintf(&b, "\n[%d] %s", i+1, desc)
		case header != "":
			fmt.Fprintf(&b, "\n[%d] %s", i+1, header)
		default:
			fmt.Fprintf(&b, "\n[%d] %s", i+1, f.Key)
		}
		for j, opt := range f.Options {
			label := strings.TrimSpace(opt.Label)
			if label == "" {
				label = opt.Value
			}
			if strings.TrimSpace(opt.Description) != "" {
				fmt.Fprintf(&b, "\n  %d. %s — %s", j+1, label, strings.TrimSpace(opt.Description))
			} else {
				fmt.Fprintf(&b, "\n  %d. %s", j+1, label)
			}
		}
	}
	b.WriteString("\nReply with one line per question (in order), or JSON {\"answers\":{...}}.")
	return b.String()
}

func buildFormDataPart(form opencode.FormInfo) map[string]any {
	data := map[string]any{
		"type":       "form_request",
		"form_id":    form.ID,
		"session_id": form.SessionID,
		"title":      form.Title,
		"fields":     form.Fields,
	}
	if kind, ok := form.Metadata["kind"].(string); ok && strings.TrimSpace(kind) != "" {
		data["kind"] = strings.TrimSpace(kind)
	}
	if len(form.Metadata) > 0 {
		data["metadata"] = cloneAnyMap(form.Metadata)
	}
	return data
}

func extractExplicitPendingTargetID(msg Message) (string, error) {
	var found string
	record := func(id string) error {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil
		}
		if found != "" && found != id {
			return fmt.Errorf("%w: conflicting request_id/form_id across message parts", errInvalidApprovalReply)
		}
		found = id
		return nil
	}

	for _, p := range msg.Parts {
		obj, ok := p.Data.(map[string]any)
		if !ok || len(obj) == 0 {
			continue
		}
		if id := firstNonEmptyString(obj, "form_id", "formId", "request_id", "requestId"); id != "" {
			if err := record(id); err != nil {
				return "", err
			}
		}
	}

	var textParts []string
	for _, p := range msg.Parts {
		if txt := strings.TrimSpace(p.TextValue()); txt != "" {
			textParts = append(textParts, txt)
		}
	}
	combined := strings.TrimSpace(strings.Join(textParts, "\n"))
	if strings.HasPrefix(combined, "{") && strings.HasSuffix(combined, "}") {
		var obj map[string]any
		if json.Unmarshal([]byte(combined), &obj) == nil && len(obj) > 0 {
			if id := firstNonEmptyString(obj, "form_id", "formId", "request_id", "requestId"); id != "" {
				if err := record(id); err != nil {
					return "", err
				}
			}
		}
	}
	return found, nil
}

// parseFormResumeMessage parses either structured JSON form answers or natural plain-text replies
// (option number, option label, multi-select list, free-form text, or dismissal) for an OpenCode v2 Form.
func parseFormResumeMessage(msg Message, form opencode.FormInfo) (parsedFormReply, error) {
	fieldByKey := make(map[string]opencode.FormField, len(form.Fields))
	for _, f := range form.Fields {
		fieldByKey[f.Key] = f
	}

	// Pass 1: Structured DataPart payloads.
	for _, p := range msg.Parts {
		obj, ok := p.Data.(map[string]any)
		if !ok || len(obj) == 0 {
			continue
		}
		if parsed, handled, err := parseFormDataObject(obj, form, fieldByKey); err != nil {
			return parsedFormReply{}, err
		} else if handled {
			return parsed, nil
		}
	}

	// Pass 2: Text parts (structured JSON object if matching form protocol, otherwise conversational text).
	var textParts []string
	for _, p := range msg.Parts {
		if txt := strings.TrimSpace(p.TextValue()); txt != "" {
			textParts = append(textParts, txt)
		}
	}
	combined := strings.TrimSpace(strings.Join(textParts, "\n"))
	if combined == "" {
		return parsedFormReply{}, fmt.Errorf("%w: empty reply for pending form %s", errInvalidFormReply, form.ID)
	}

	if strings.HasPrefix(combined, "{") && strings.HasSuffix(combined, "}") {
		var obj map[string]any
		if json.Unmarshal([]byte(combined), &obj) == nil && len(obj) > 0 {
			if parsed, handled, err := parseFormDataObject(obj, form, fieldByKey); err != nil {
				return parsedFormReply{}, err
			} else if handled {
				return parsed, nil
			}
		}
	}

	return parseFormPlainText(combined, form)
}

func parseFormDataObject(obj map[string]any, form opencode.FormInfo, fieldByKey map[string]opencode.FormField) (parsedFormReply, bool, error) {
	formID := firstNonEmptyString(obj, "form_id", "formId", "request_id", "requestId")
	if formID != "" && formID != form.ID {
		return parsedFormReply{}, true, fmt.Errorf("%w: form_id %q does not match pending form %q", errInvalidFormReply, formID, form.ID)
	}

	// Explicit cancellation payload.
	if cancelBool, ok := obj["cancel"].(bool); ok && cancelBool {
		msg := firstNonEmptyString(obj, "message", "reason")
		if msg == "" {
			msg = "User dismissed the form"
		}
		return parsedFormReply{FormID: form.ID, Cancel: true, CancelMessage: msg}, true, nil
	}
	if rawAct := strings.ToLower(firstNonEmptyString(obj, "action", "decision")); rawAct == "cancel" || rawAct == "dismiss" || rawAct == "skip" {
		msg := firstNonEmptyString(obj, "message", "reason")
		if msg == "" {
			msg = "User dismissed the form"
		}
		return parsedFormReply{FormID: form.ID, Cancel: true, CancelMessage: msg}, true, nil
	}

	// Nested {"answers": {...}} or {"answer": {...}}.
	var rawAnswers map[string]any
	if m, ok := obj["answers"].(map[string]any); ok {
		rawAnswers = m
	} else if m, ok := obj["answer"].(map[string]any); ok {
		rawAnswers = m
	} else {
		// Check whether top-level keys directly match form fields.
		matchedAnyField := false
		for k := range obj {
			if _, ok := fieldByKey[k]; ok {
				matchedAnyField = true
				break
			}
		}
		if !matchedAnyField {
			if formID != "" {
				return parsedFormReply{}, true, fmt.Errorf("%w: JSON payload for form %s missing answers", errInvalidFormReply, form.ID)
			}
			// Not a structured form envelope — allow caller to answer a question with a JSON snippet.
			return parsedFormReply{}, false, nil
		}
		rawAnswers = map[string]any{}
		for k, v := range obj {
			if _, ok := fieldByKey[k]; ok {
				rawAnswers[k] = v
			}
		}
	}

	answer := make(map[string]any, len(rawAnswers))
	for k, v := range rawAnswers {
		f, exists := fieldByKey[k]
		if !exists {
			return parsedFormReply{}, true, fmt.Errorf("%w: unknown form field %q", errInvalidFormReply, k)
		}
		coerced, err := coerceFieldAnyValue(f, v)
		if err != nil {
			return parsedFormReply{}, true, err
		}
		answer[k] = coerced
	}
	if err := validateRequiredFormAnswers(form, answer); err != nil {
		return parsedFormReply{}, true, err
	}
	return parsedFormReply{FormID: form.ID, Answer: answer}, true, nil
}

func parseFormPlainText(text string, form opencode.FormInfo) (parsedFormReply, error) {
	fields := visibleFormFields(form)
	if len(fields) == 0 {
		return parsedFormReply{FormID: form.ID, Answer: map[string]any{}}, nil
	}

	if len(fields) == 1 {
		f := fields[0]
		if matched, val := matchFormOption(f, text); matched {
			if f.Type == "multiselect" {
				return parsedFormReply{FormID: form.ID, Answer: map[string]any{f.Key: []string{val}}}, nil
			}
			return parsedFormReply{FormID: form.ID, Answer: map[string]any{f.Key: val}}, nil
		}
		val, err := coerceFieldTextValue(f, text)
		if err != nil {
			return parsedFormReply{}, err
		}
		answer := map[string]any{f.Key: val}
		if err := validateRequiredFormAnswers(form, answer); err != nil {
			return parsedFormReply{}, err
		}
		return parsedFormReply{FormID: form.ID, Answer: answer}, nil
	}

	// Multi-field form.
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			lines = append(lines, t)
		}
	}

	answer := make(map[string]any, len(fields))
	// Check explicit keyed/numbered lines like "q0: Foo", "1: Foo", "1. Foo".
	if keyed, ok, err := tryParseKeyedFormLines(lines, fields); err != nil {
		return parsedFormReply{}, err
	} else if ok {
		answer = keyed
	} else if len(lines) == len(fields) {
		for i, f := range fields {
			val, err := coerceFieldTextValue(f, lines[i])
			if err != nil {
				return parsedFormReply{}, err
			}
			answer[f.Key] = val
		}
	} else if len(lines) == 1 {
		// Try comma-separated positional answers when every field is scalar (e.g. "1, 2").
		parts := splitReplyTokens(lines[0])
		allScalar := true
		for _, f := range fields {
			if f.Type == "multiselect" {
				allScalar = false
				break
			}
		}
		if allScalar && len(parts) == len(fields) {
			allOK := true
			tmp := make(map[string]any, len(fields))
			for i, f := range fields {
				val, err := coerceFieldTextValue(f, parts[i])
				if err != nil {
					allOK = false
					break
				}
				tmp[f.Key] = val
			}
			if allOK {
				answer = tmp
			}
		}
		if len(answer) == 0 {
			// Fall back to placing natural-language free-form response on the first field if it permits custom input.
			val, err := coerceFieldTextValue(fields[0], text)
			if err != nil {
				return parsedFormReply{}, err
			}
			answer[fields[0].Key] = val
		}
	} else {
		// Assign as many lines as available in order; join overflow lines into the last field.
		for i, f := range fields {
			if i >= len(lines) {
				break
			}
			raw := lines[i]
			if i == len(fields)-1 && len(lines) > len(fields) {
				raw = strings.Join(lines[i:], "\n")
			}
			val, err := coerceFieldTextValue(f, raw)
			if err != nil {
				return parsedFormReply{}, err
			}
			answer[f.Key] = val
		}
	}

	if err := validateRequiredFormAnswers(form, answer); err != nil {
		return parsedFormReply{}, err
	}
	return parsedFormReply{FormID: form.ID, Answer: answer}, nil
}

func tryParseKeyedFormLines(lines []string, fields []opencode.FormField) (map[string]any, bool, error) {
	byKey := make(map[string]opencode.FormField, len(fields))
	byTitle := make(map[string]opencode.FormField, len(fields))
	for _, f := range fields {
		byKey[strings.ToLower(f.Key)] = f
		if t := strings.ToLower(strings.TrimSpace(f.Title)); t != "" {
			byTitle[t] = f
		}
	}

	out := make(map[string]any, len(fields))
	matched := 0
	for _, line := range lines {
		sepIdx := -1
		for _, sep := range []string{":", "：", "="} {
			if idx := strings.Index(line, sep); idx > 0 && (sepIdx < 0 || idx < sepIdx) {
				sepIdx = idx
			}
		}
		if sepIdx <= 0 {
			continue
		}
		rawKey := strings.TrimSpace(strings.Trim(line[:sepIdx], "[]()"))
		rawVal := strings.TrimSpace(line[sepIdx+1:])
		if strings.HasPrefix(rawVal, "：") {
			rawVal = strings.TrimSpace(strings.TrimPrefix(rawVal, "："))
		}
		if rawKey == "" || rawVal == "" {
			continue
		}

		var target opencode.FormField
		var ok bool
		if f, exists := byKey[strings.ToLower(rawKey)]; exists {
			target, ok = f, true
		} else if f, exists := byTitle[strings.ToLower(rawKey)]; exists {
			target, ok = f, true
		} else if idx, err := strconv.Atoi(rawKey); err == nil && idx >= 1 && idx <= len(fields) {
			target, ok = fields[idx-1], true
		}
		if !ok {
			continue
		}
		val, err := coerceFieldTextValue(target, rawVal)
		if err != nil {
			return nil, true, err
		}
		out[target.Key] = val
		matched++
	}
	if matched == 0 {
		return nil, false, nil
	}
	return out, true, nil
}

func matchFormOption(field opencode.FormField, raw string) (bool, string) {
	if len(field.Options) == 0 {
		return false, ""
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, ""
	}
	// Strip optional leading bullet/option punctuation like "1." or "#1".
	numCandidate := strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(trimmed, "."), "#"))
	if idx, err := strconv.Atoi(numCandidate); err == nil && idx >= 1 && idx <= len(field.Options) {
		return true, field.Options[idx-1].Value
	}
	lower := strings.ToLower(trimmed)
	for _, opt := range field.Options {
		if strings.EqualFold(trimmed, opt.Value) || strings.EqualFold(trimmed, opt.Label) {
			return true, opt.Value
		}
		// Allow matching label without trailing "(Recommended)".
		baseLabel := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(opt.Label, "(Recommended)")))
		if baseLabel != "" && lower == baseLabel {
			return true, opt.Value
		}
	}
	return false, ""
}

func splitReplyTokens(raw string) []string {
	normalized := strings.NewReplacer("，", ",", "；", ",", ";", ",", "\n", ",").Replace(raw)
	var out []string
	for _, part := range strings.Split(normalized, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func coerceFieldAnyValue(field opencode.FormField, v any) (any, error) {
	switch field.Type {
	case "external":
		if b, ok := v.(bool); ok && b {
			return true, nil
		}
		return nil, fmt.Errorf("%w: external field %q must be acknowledged with true", errInvalidFormReply, field.Key)
	case "boolean":
		if b, ok := v.(bool); ok {
			return b, nil
		}
		if s, ok := v.(string); ok {
			return coerceFieldTextValue(field, s)
		}
		return nil, fmt.Errorf("%w: field %q expects a boolean", errInvalidFormReply, field.Key)
	case "integer":
		switch n := v.(type) {
		case float64:
			if n != float64(int64(n)) {
				return nil, fmt.Errorf("%w: field %q expects an integer", errInvalidFormReply, field.Key)
			}
			return int64(n), nil
		case int:
			return int64(n), nil
		case int64:
			return n, nil
		case string:
			return coerceFieldTextValue(field, n)
		default:
			return nil, fmt.Errorf("%w: field %q expects an integer", errInvalidFormReply, field.Key)
		}
	case "number":
		switch n := v.(type) {
		case float64:
			return n, nil
		case int:
			return float64(n), nil
		case int64:
			return float64(n), nil
		case string:
			return coerceFieldTextValue(field, n)
		default:
			return nil, fmt.Errorf("%w: field %q expects a number", errInvalidFormReply, field.Key)
		}
	case "multiselect":
		switch arr := v.(type) {
		case []string:
			return resolveMultiselectValues(field, arr)
		case []any:
			strs := make([]string, 0, len(arr))
			for _, item := range arr {
				s, ok := item.(string)
				if !ok {
					s = fmt.Sprint(item)
				}
				strs = append(strs, s)
			}
			return resolveMultiselectValues(field, strs)
		case string:
			return coerceFieldTextValue(field, arr)
		default:
			return nil, fmt.Errorf("%w: field %q expects a list of strings", errInvalidFormReply, field.Key)
		}
	default: // "string"
		s, ok := v.(string)
		if !ok {
			s = fmt.Sprint(v)
		}
		return coerceFieldTextValue(field, s)
	}
}

func coerceFieldTextValue(field opencode.FormField, raw string) (any, error) {
	trimmed := strings.TrimSpace(raw)
	switch field.Type {
	case "external":
		return true, nil
	case "boolean":
		switch strings.ToLower(strings.TrimRight(trimmed, ".!。！")) {
		case "true", "yes", "y", "1", "ok", "confirm", "是", "好", "确认", "同意":
			return true, nil
		case "false", "no", "n", "0", "否", "不", "不要", "不同意":
			return false, nil
		default:
			return nil, fmt.Errorf("%w: field %q expects true/false (yes/no)", errInvalidFormReply, field.Key)
		}
	case "integer":
		n, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: field %q expects an integer", errInvalidFormReply, field.Key)
		}
		return n, nil
	case "number":
		n, err := strconv.ParseFloat(trimmed, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: field %q expects a number", errInvalidFormReply, field.Key)
		}
		return n, nil
	case "multiselect":
		tokens := splitReplyTokens(trimmed)
		if len(tokens) == 0 && trimmed != "" {
			tokens = []string{trimmed}
		}
		return resolveMultiselectValues(field, tokens)
	default: // "string"
		if matched, val := matchFormOption(field, trimmed); matched {
			return val, nil
		}
		if len(field.Options) > 0 && !field.Custom {
			return nil, fmt.Errorf("%w: invalid option %q for field %q (reply with 1-%d or an option label)", errInvalidFormReply, trimmed, field.Key, len(field.Options))
		}
		return trimmed, nil
	}
}

func resolveMultiselectValues(field opencode.FormField, items []string) ([]string, error) {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		val := trimmed
		if matched, resolved := matchFormOption(field, trimmed); matched {
			val = resolved
		} else if len(field.Options) > 0 && !field.Custom {
			return nil, fmt.Errorf("%w: invalid option %q for multiselect field %q", errInvalidFormReply, trimmed, field.Key)
		}
		if _, dup := seen[val]; dup {
			continue
		}
		seen[val] = struct{}{}
		out = append(out, val)
	}
	return out, nil
}

func validateRequiredFormAnswers(form opencode.FormInfo, answer map[string]any) error {
	for _, f := range form.Fields {
		if f.Hidden || !f.Required {
			continue
		}
		if !isFormFieldActive(f, answer) {
			continue
		}
		if _, ok := answer[f.Key]; !ok {
			return fmt.Errorf("%w: missing required field %q", errInvalidFormReply, f.Key)
		}
	}
	return nil
}

func isFormFieldActive(field opencode.FormField, answer map[string]any) bool {
	if len(field.When) == 0 {
		return true
	}
	for _, w := range field.When {
		val, ok := answer[w.Key]
		if !ok {
			return false
		}
		hit := false
		switch arr := val.(type) {
		case []string:
			for _, item := range arr {
				if fmt.Sprint(item) == fmt.Sprint(w.Value) {
					hit = true
					break
				}
			}
		default:
			hit = fmt.Sprint(val) == fmt.Sprint(w.Value)
		}
		if w.Op == "eq" && !hit {
			return false
		}
		if w.Op == "neq" && hit {
			return false
		}
	}
	return true
}
