package llm

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Local models served without a matching tool-call parser (or quantized
// models that drift from their training format) often write tool calls into
// the text content instead of the structured tool_calls field. ExtractToolCalls
// recovers them. It returns the calls and the content with the call markup
// removed.
//
// Formats handled:
//   - Qwen3-Coder XML:  <tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>
//   - Hermes/Qwen2.5:   <tool_call>{"name":..., "arguments":{...}}</tool_call>
//   - Mistral/Devstral: [TOOL_CALLS][{"name":..., "arguments":{...}}]  or  [TOOL_CALLS]NAME[ARGS]{...}
//   - Granite:          <|tool_call|>[{"name":..., "arguments":{...}}]  (the marker is a special
//     token that servers usually strip, so a bare JSON list is accepted when
//     every NAME is a known tool)
//   - JSON block:       ```json {"name":..., "arguments":{...}} ``` or a fenced list of those
//     (only if every NAME is a known tool)
//
// Only one format is parsed per reply: the one that starts first (see
// firstFormat). Markup of another format after it is argument text.
func ExtractToolCalls(content string, tools []ToolSpec) ([]ToolCall, string) {
	known := map[string]ToolSpec{}
	for _, t := range tools {
		known[t.Name] = t
	}
	parse, at := firstFormat(content)
	if parse == nil {
		return nil, content
	}
	// Text before the format starts is prose, whatever it contains.
	calls, rest := parse(content[at:], known)
	if len(calls) == 0 {
		return nil, content
	}
	return number(calls), strings.TrimSpace(content[:at] + rest)
}

type formatParser func(string, map[string]ToolSpec) ([]ToolCall, string)

var reQwenOpen = regexp.MustCompile(`<function=[A-Za-z0-9_\-]+>`)

// firstFormat returns the parser for the format that starts first in s,
// and where it starts, or nil. Every parser used to run over the whole
// reply in a fixed order, and Qwen XML needs no quotes, so it survives JSON
// escaping: a Qwen call written inside a Mistral, Hermes, fenced or Granite
// call's arguments ran instead of that call. After <tool_call>, the next text decides between
// Qwen (<function=) and Hermes. A bare list or object counts only when it is
// the whole reply, and a fence only when it is tagged json, or untagged
// with a body that starts as JSON; parseJSONBlocks reads no other fence. A
// ```json fence whose body is not a call still counts, so markup inside it
// is not parsed. Fences are paired, so a closer is never taken for an
// opener. On a tie the earlier entry wins: [TOOL_CALLS] before a bare list.
func firstFormat(s string) (formatParser, int) {
	best, pick := len(s), formatParser(nil)
	at := func(i int, p formatParser) {
		if i >= 0 && i < best {
			best, pick = i, p
		}
	}
	if i := strings.Index(s, "<tool_call>"); i >= 0 {
		if strings.HasPrefix(strings.TrimLeft(s[i+len("<tool_call>"):], " \t\r\n"), "<function=") {
			at(i, parseQwenXML)
		} else {
			at(i, parseHermes)
		}
	}
	if loc := reQwenOpen.FindStringIndex(s); loc != nil {
		at(loc[0], parseQwenXML)
	}
	at(strings.Index(s, "[TOOL_CALLS]"), parseMistral)
	at(strings.Index(s, graniteMarker), parseGranite)
	t := strings.TrimSpace(s)
	start := len(s) - len(strings.TrimLeftFunc(s, unicode.IsSpace))
	if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
		at(start, parseGranite)
	}
	if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
		at(start, parseJSONBlocks)
	}
	for i := 0; ; {
		loc := reFenceOpen.FindStringSubmatchIndex(s[i:])
		if loc == nil {
			break
		}
		lang, bodyAt := s[i+loc[2]:i+loc[3]], i+loc[1]
		if lang == "json" || lang == "JSON" || (lang == "" && jsonLed(s[bodyAt:])) {
			at(i+loc[0], parseJSONBlocks)
			break
		}
		rel := strings.Index(s[bodyAt:], "```")
		if rel < 0 {
			break
		}
		i = bodyAt + rel + 3
	}
	return pick, best
}

func jsonLed(s string) bool {
	s = strings.TrimLeft(s, " \t\r\n")
	return strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")
}

func number(calls []ToolCall) []ToolCall {
	for i := range calls {
		calls[i].ID = fmt.Sprintf("call_fb_%d", i)
	}
	return calls
}

var reQwenFunc = regexp.MustCompile(`(?s)^<function=([A-Za-z0-9_\-]+)>(.*?)</function>`)

// parseQwenXML reads consecutive Qwen3-Coder calls from the start of s,
// each a <function> block, optionally inside <tool_call>. The first text
// that is not a call ends them; markup after it is text. A function whose
// body is not a list of unique parameters (a </parameter> or <parameter=
// inside a value, which this format cannot escape) is not a call, and then
// no call in the reply is: the text that follows would otherwise be applied
// as a different path or a different tool.
func parseQwenXML(s string, known map[string]ToolSpec) ([]ToolCall, string) {
	var calls []ToolCall
	rest := s
	for {
		t := strings.TrimLeft(rest, " \t\r\n")
		wrapped := strings.HasPrefix(t, "<tool_call>")
		if wrapped {
			t = strings.TrimLeft(t[len("<tool_call>"):], " \t\r\n")
		}
		m := reQwenFunc.FindStringSubmatch(t)
		if m == nil {
			break
		}
		args, good := qwenParameters(m[2], known[m[1]])
		if !good {
			return nil, s
		}
		b, _ := json.Marshal(args)
		calls = append(calls, ToolCall{Name: m[1], Args: b, Source: SourceQwenXML})
		t = t[len(m[0]):]
		// The stop sequence can drop the final </tool_call>.
		if u := strings.TrimLeft(t, " \t\r\n"); wrapped && strings.HasPrefix(u, "</tool_call>") {
			t = u[len("</tool_call>"):]
		}
		rest = t
	}
	return calls, strings.TrimSpace(rest)
}

// qwenParameters reads one <function> body. The body must be only
// <parameter=name>value</parameter> elements, separated by whitespace, with
// each name used once. A value is the raw text up to the next </parameter>;
// this format has no escape, so a tag inside the value is the same byte
// sequence as the end of the parameter. That call is refused.
func qwenParameters(body string, spec ToolSpec) (map[string]any, bool) {
	args := map[string]any{}
	s := body
	// Qwen3-Coder puts every tag on its own line. Once a call does, a tag
	// glued to text is markup written inside a value: it could set a
	// parameter the call had not set yet (overwrite=true).
	framed := false
	for {
		t := strings.TrimLeft(s, " \t\r\n")
		if t == "" {
			return args, true
		}
		if framed && !strings.Contains(s[:len(s)-len(t)], "\n") {
			return nil, false
		}
		s = t
		const open = "<parameter="
		if !strings.HasPrefix(s, open) {
			return nil, false
		}
		name, after, found := strings.Cut(s[len(open):], ">")
		if !found || !qwenName(name) {
			return nil, false
		}
		if _, dup := args[name]; dup {
			return nil, false
		}
		val, rest, found := strings.Cut(after, "</parameter>")
		if !found || strings.Contains(val, "<parameter=") {
			return nil, false
		}
		if len(args) == 0 {
			framed = strings.HasPrefix(val, "\n")
		}
		if framed && (!strings.HasPrefix(val, "\n") || !strings.HasSuffix(val, "\n")) {
			return nil, false
		}
		// A name the schema lacks can be a </parameter><parameter=x> written
		// inside the value. ValidateArgs would drop it silently and apply the
		// value cut short, so the call is refused. Unknown tools never run.
		p, inSchema := spec.Properties[name]
		if spec.Name != "" && !inSchema {
			return nil, false
		}
		args[name] = coerceXMLValue(trimOneNewline(val), p.Type)
		s = rest
	}
}

func qwenName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// Qwen3-Coder emits a newline after <parameter=x> and before </parameter>;
// strip exactly one on each side so code values keep their own whitespace.
func trimOneNewline(v string) string {
	v = strings.TrimPrefix(v, "\n")
	v = strings.TrimSuffix(v, "\n")
	return v
}

func coerceXMLValue(v, typ string) any {
	switch typ {
	case "integer":
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	case "number":
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			return f
		}
	case "boolean":
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
	case "array", "object":
		var x any
		if err := json.Unmarshal([]byte(RepairJSON(v)), &x); err == nil {
			return x
		}
	}
	return v
}

type nameArgs struct {
	Name       string          `json:"name"`
	Arguments  json.RawMessage `json:"arguments"`
	Parameters json.RawMessage `json:"parameters"`
}

func (n nameArgs) toCall(src string) ToolCall {
	a := n.Arguments
	if len(a) == 0 {
		a = n.Parameters
	}
	return ToolCall{Name: n.Name, Args: normalizeArgs(a), Source: src}
}

// parseHermes reads Hermes/Qwen2.5 calls. Each <tool_call> must hold one
// JSON object, scanned with string boundaries, followed by </tool_call> or
// the end of the reply (servers use the closer as a stop sequence). A
// </tool_call> inside an argument therefore neither ends the call nor
// starts another. The first <tool_call> that is not such a call, or text
// after a call, ends the scan: searching on would run a call written inside
// an argument or quoted in prose.
func parseHermes(s string, _ map[string]ToolSpec) ([]ToolCall, string) {
	const open, closeTag = "<tool_call>", "</tool_call>"
	if !strings.Contains(s, open) {
		return nil, s
	}
	var calls []ToolCall
	var b strings.Builder
	for i := 0; i < len(s); {
		rel := strings.Index(s[i:], open)
		if rel < 0 {
			b.WriteString(s[i:])
			break
		}
		start := i + rel
		if len(calls) > 0 && strings.TrimSpace(s[i:start]) != "" {
			// Text after a call ends the calls; markup in it is text.
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i:start])
		obj := skipSpace(s, start+len(open))
		n, ok := jsonObjectEnd(s[obj:])
		j := skipSpace(s, obj+n)
		var na nameArgs
		if !ok || (j < len(s) && !strings.HasPrefix(s[j:], closeTag)) ||
			json.Unmarshal([]byte(RepairJSON(s[obj:obj+n])), &na) != nil || na.Name == "" {
			b.WriteString(s[start:])
			break
		}
		calls = append(calls, na.toCall(SourceHermes))
		i = j + len(closeTag)
	}
	if len(calls) == 0 {
		return nil, s
	}
	return calls, strings.TrimSpace(b.String())
}

// v11 call head: name, then optional [ARGS]. The JSON object is not part of
// this match; it is scanned separately so a "}" or "[TOOL_CALLS]" inside a
// string does not end the object or start another call.
// [ARGS] is optional: Ollama strips it as a control token but can leave
// [TOOL_CALLS] in the text (captured from Devstral-Small-2507 on Ollama
// v0.40.16, GOV-10). Without [ARGS] the name must be a known tool.
var reMistralV11Head = regexp.MustCompile(`^\s*([A-Za-z0-9_\-]+)\s*(\[ARGS\])?\s*`)

func parseMistral(s string, known map[string]ToolSpec) ([]ToolCall, string) {
	idx := strings.Index(s, "[TOOL_CALLS]")
	if idx < 0 {
		return nil, s
	}
	payload := strings.TrimSpace(s[idx+len("[TOOL_CALLS]"):])
	// Older format first: [TOOL_CALLS][{"name":...}] or {"name":...}. A v11
	// scan of it would read a marker inside its strings as a new call.
	fixed := RepairJSON(payload)
	var arr []nameArgs
	if err := json.Unmarshal([]byte(fixed), &arr); err != nil {
		var one nameArgs
		if json.Unmarshal([]byte(fixed), &one) != nil || one.Name == "" {
			// Newer tokenizer format: name[ARGS]{...}[TOOL_CALLS]...
			if v11 := parseMistralV11(payload, known); len(v11) > 0 {
				return v11, strings.TrimSpace(s[:idx])
			}
			return nil, s
		}
		arr = []nameArgs{one}
	}
	var calls []ToolCall
	for _, na := range arr {
		if na.Name != "" {
			calls = append(calls, na.toCall(SourceMistral))
		}
	}
	return calls, strings.TrimSpace(s[:idx])
}

// parseMistralV11 reads back-to-back [TOOL_CALLS]name[ARGS]{...} calls
// from the start of s. A marker counts only right after a complete call
// object; a marker or brace inside a JSON string is argument text. The scan
// stops at the first text that is not a call and never searches ahead for
// a marker, which may be inside a string. Splitting on the marker before
// parsing the JSON used to drop an edit of a file that mentions the marker
// and let a truncated edit run the command written inside its arguments.
func parseMistralV11(s string, known map[string]ToolSpec) []ToolCall {
	const marker = "[TOOL_CALLS]"
	var calls []ToolCall
	for i := 0; i < len(s); {
		// The head must start at i; a match further on may be argument text.
		m := reMistralV11Head.FindStringSubmatchIndex(s[i:])
		if m == nil || m[0] != 0 {
			break
		}
		objStart := i + m[1]
		if objStart >= len(s) || s[objStart] != '{' {
			break
		}
		rel, ok := jsonObjectEnd(s[objStart:])
		if !ok {
			break
		}
		objEnd := objStart + rel
		j := skipSpace(s, objEnd)
		if strings.HasPrefix(s[j:], "</s>") {
			j = skipSpace(s, j+len("</s>"))
		}
		if j < len(s) && !strings.HasPrefix(s[j:], marker) {
			break
		}
		name := s[i+m[2] : i+m[3]]
		if _, knownName := known[name]; m[4] >= 0 || knownName {
			calls = append(calls, ToolCall{Name: name, Args: normalizeArgs(json.RawMessage(s[objStart:objEnd])), Source: SourceMistral})
		}
		i = j + len(marker)
	}
	return calls
}

// jsonObjectEnd returns the length of the object at the start of s.
// Braces inside strings do not count, and an unclosed object is not an object.
func jsonObjectEnd(s string) (int, bool) {
	if s == "" || s[0] != '{' {
		return 0, false
	}
	depth := 0
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
				continue
			}
			switch c {
			case '\\':
				esc = true
			case '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t') {
		i++
	}
	return i
}

const graniteMarker = "<|tool_call|>"

// parseGranite reads Granite's tool-call list. Without the marker, the
// content must be nothing but the list and every name a known tool, so that
// ordinary JSON in a reply is not mistaken for a call.
func parseGranite(s string, known map[string]ToolSpec) ([]ToolCall, string) {
	t, before := strings.TrimSpace(s), ""
	if i := strings.Index(t, graniteMarker); i >= 0 {
		before, t = strings.TrimSpace(t[:i]), strings.TrimSpace(t[i+len(graniteMarker):])
	} else if !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]") {
		return nil, s
	}
	var arr []nameArgs
	if json.Unmarshal([]byte(RepairJSON(t)), &arr) != nil || len(arr) == 0 {
		return nil, s
	}
	var calls []ToolCall
	for _, na := range arr {
		if _, ok := known[na.Name]; !ok {
			return nil, s
		}
		calls = append(calls, na.toCall(SourceGranite))
	}
	return calls, before
}

// A fence opener: ``` and an optional language tag, then a newline.
var reFenceOpen = regexp.MustCompile("```([A-Za-z0-9_+.#-]*)[ \t]*\r?\n")

// fenceCloser is the next ``` that is outside a JSON string. A fence inside
// a string is argument text. The scan is not a full JSON parser: a quote in
// an unclosed string can make it stop at a later fence, and the caller must
// not repair a body that still contains ```.
func fenceCloser(s string) int {
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if i+3 <= len(s) && s[i:i+3] == "```" {
			return i
		}
	}
	return -1
}

func parseJSONBlocks(s string, known map[string]ToolSpec) ([]ToolCall, string) {
	var calls []ToolCall
	try := func(raw string) bool {
		fixed := RepairJSON(raw)
		// A list of calls (Granite and others write one when they fall back
		// to a code fence): every element must name a known tool.
		if strings.HasPrefix(strings.TrimSpace(fixed), "[") {
			var arr []nameArgs
			if json.Unmarshal([]byte(fixed), &arr) != nil || len(arr) == 0 {
				return false
			}
			for _, na := range arr {
				if _, ok := known[na.Name]; !ok {
					return false
				}
			}
			for _, na := range arr {
				calls = append(calls, na.toCall(SourceJSON))
			}
			return true
		}
		var na nameArgs
		if json.Unmarshal([]byte(fixed), &na) != nil {
			return false
		}
		if _, ok := known[na.Name]; !ok {
			return false
		}
		calls = append(calls, na.toCall(SourceJSON))
		return true
	}
	// A reply that is one object is that call or nothing. A fence inside it
	// is argument text, even when an unescaped quote broke the object.
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
		if try(t) {
			return calls, ""
		}
		return nil, s
	}
	// A fence ends a block only after one JSON value. ``` inside a string
	// stays part of that value. Repairing up to the first fence would turn
	// an edit of a markdown sample into a write of only the text before the
	// sample. A body that still contains a fence is not repaired into a call.
	type span struct{ start, end int }
	var cut []span
	for i := 0; i < len(s); {
		loc := reFenceOpen.FindStringSubmatchIndex(s[i:])
		if loc == nil {
			break
		}
		opener := i + loc[0]
		bodyAt := i + loc[1]
		// Only an untagged or json fence whose body starts as JSON can be a
		// call, as firstFormat assumes. Any other fence ends at the next ```:
		// its quotes are not JSON strings, and RepairJSON would strip prose to
		// find a call. If it is the fence firstFormat chose, nothing is a call.
		if lang := s[i+loc[2] : i+loc[3]]; (lang != "" && lang != "json" && lang != "JSON") || !jsonLed(s[bodyAt:]) {
			if opener == 0 {
				return nil, s
			}
			rel := strings.Index(s[bodyAt:], "```")
			if rel < 0 {
				break
			}
			i = bodyAt + rel + 3
			continue
		}
		dec := json.NewDecoder(strings.NewReader(s[bodyAt:]))
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == nil {
			after := bodyAt + int(dec.InputOffset())
			tail := s[after:]
			trimmed := strings.TrimLeft(tail, " \t\r\n")
			if strings.HasPrefix(trimmed, "```") {
				end := after + (len(tail) - len(trimmed)) + 3
				if try(string(raw)) {
					cut = append(cut, span{opener, end})
				}
				i = end
				continue
			}
			if rel := strings.Index(s[after:], "```"); rel >= 0 {
				i = after + rel + 3
				continue
			}
			break
		}
		rel := fenceCloser(s[bodyAt:])
		if rel < 0 {
			tail := s[bodyAt:]
			if !strings.Contains(tail, "```") && try(tail) {
				cut = append(cut, span{opener, len(s)})
			}
			break
		}
		body := s[bodyAt : bodyAt+rel]
		end := bodyAt + rel + 3
		if !strings.Contains(body, "```") && try(body) {
			cut = append(cut, span{opener, end})
		}
		if end <= i {
			break
		}
		i = end
	}
	rest := s
	for n := len(cut) - 1; n >= 0; n-- {
		rest = rest[:cut[n].start] + rest[cut[n].end:]
	}
	return calls, strings.TrimSpace(rest)
}

// normalizeArgs turns whatever the server returned into a JSON object:
// handles double-encoded strings ("{\"a\":1}"), empty args, and minor syntax
// errors.
func normalizeArgs(raw json.RawMessage) json.RawMessage {
	t := strings.TrimSpace(string(raw))
	if t == "" || t == "null" {
		return json.RawMessage("{}")
	}
	if strings.HasPrefix(t, `"`) {
		var inner string
		if json.Unmarshal([]byte(t), &inner) == nil {
			t = strings.TrimSpace(inner)
		}
	}
	if json.Valid([]byte(t)) {
		return objectOrMarker(t)
	}
	if r := RepairJSON(t); json.Valid([]byte(r)) {
		return objectOrMarker(r)
	}
	return unparseable(t)
}

// UnparseableKey marks arguments that could not be turned into a JSON
// object; ValidateArgs reports them to the model instead of guessing.
const UnparseableKey = "_govcode_unparseable_arguments"

func unparseable(raw string) json.RawMessage {
	if len(raw) > 500 {
		raw = raw[:500]
	}
	b, _ := json.Marshal(map[string]string{UnparseableKey: raw})
	return b
}

// objectOrMarker accepts only a JSON object; arrays, strings and numbers
// are reported as unparseable arguments.
func objectOrMarker(s string) json.RawMessage {
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) != nil {
		return unparseable(s)
	}
	return json.RawMessage(s)
}

var reTrailingComma = regexp.MustCompile(`,\s*([}\]])`)

// RepairJSON fixes the faults local models most often make in JSON:
// surrounding code fences, leading prose, trailing commas, and a missing
// final brace. It returns the input unchanged if repair does not help.
// fixInvalidEscapes makes a backslash that does not start a valid JSON
// escape literal. Models writing C, Ada or COBOL into a JSON string often
// leave '\0' or '\x41' as is; JSON rejects those, and the whole tool-call
// list was lost. The model meant the backslash itself, so it is doubled.
func fixInvalidEscapes(t string) string {
	var b strings.Builder
	inStr := false
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !inStr {
			if c == '"' {
				inStr = true
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '"':
			inStr = false
		case '\\':
			if i+1 < len(t) && strings.IndexByte(`"\\/bfnrtu`, t[i+1]) >= 0 {
				if t[i+1] == 'u' && !(i+5 < len(t) && isHex4(t[i+2:i+6])) {
					b.WriteString(`\\`)
					continue
				}
				b.WriteByte(c)
				b.WriteByte(t[i+1])
				i++
				continue
			}
			b.WriteString(`\\`)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isHex4(s string) bool {
	for i := 0; i < 4; i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func RepairJSON(s string) string {
	t := strings.TrimSpace(s)
	t = strings.TrimPrefix(t, "```json")
	t = strings.TrimPrefix(t, "```")
	t = strings.TrimSuffix(t, "```")
	t = strings.TrimSpace(t)
	if json.Valid([]byte(t)) {
		return t
	}
	if i := strings.IndexAny(t, "{["); i > 0 {
		t = t[i:]
	}
	t = fixInvalidEscapes(t)
	t = reTrailingComma.ReplaceAllString(t, "$1")
	if json.Valid([]byte(t)) {
		return t
	}
	// Close unbalanced braces/brackets (truncated output), outside strings.
	var stack []byte
	inStr, esc := false, false
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch {
		case esc:
			esc = false
		case c == '\\' && inStr:
			esc = true
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '{' || c == '[':
			stack = append(stack, c)
		case (c == '}' || c == ']') && len(stack) > 0:
			stack = stack[:len(stack)-1]
		}
	}
	fixed := t
	if inStr {
		fixed += `"`
	}
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] == '{' {
			fixed += "}"
		} else {
			fixed += "]"
		}
	}
	if json.Valid([]byte(fixed)) {
		return fixed
	}
	return s
}
