package script

import (
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// SourceOrigin marks the first line of a source file in the expanded script.
// Import rewriting and type erasure preserve line breaks within each file.
type SourceOrigin struct {
	File string
	Line int
}

const sourcePrefix = "// sandclave-sources: "

// SourceHeader keeps the table with the source across reloads, draft tests
// and compilation cache hits. Labels are diagnostic only, never file inputs.
func SourceHeader(origins []SourceOrigin, body string) string {
	b, _ := json.Marshal(origins)
	// Bind the generated table to this exact body so pasted comments and
	// stale source tables can't redirect diagnostics after edits.
	key := cacheKey(string(b), true, body)
	return sourcePrefix + hex.EncodeToString(key[:]) + " " + string(b)
}

type sourceMap []SourceOrigin

func readSources(src string) sourceMap {
	_, rest, _ := strings.Cut(src, "\n")
	header, ok := strings.CutPrefix(rest, sourcePrefix)
	if !ok {
		return nil
	}
	line, body, _ := strings.Cut(header, "\n")
	checksum, data, _ := strings.Cut(line, " ")
	key := cacheKey(data, true, body)
	if checksum != hex.EncodeToString(key[:]) {
		return nil
	}
	var origins sourceMap
	if json.Unmarshal([]byte(data), &origins) != nil {
		return nil
	}
	prev := 2
	for _, origin := range origins {
		if origin.Line <= prev || origin.File == "" || strings.ContainsAny(origin.File, "\r\n") {
			return nil
		}
		prev = origin.Line
	}
	return origins
}

// remap rewrites only QuickJS stack frames for this exact compilation unit.
// Error messages and frames from the prelude or other programs are untouched.
func (origins sourceMap) remap(name, msg string) string {
	if len(origins) == 0 || name == "" {
		return msg
	}
	lines := strings.Split(msg, "\n")
	for i, frame := range lines {
		if i == 0 || !strings.HasPrefix(frame, "    at ") {
			continue
		}
		pos := strings.LastIndex(frame, name+":")
		if pos < 0 || !(strings.HasSuffix(frame[:pos], "(") || strings.TrimSpace(frame[:pos]) == "at") {
			continue
		}
		rest := frame[pos+len(name)+1:]
		number, column, hasColumn := strings.Cut(strings.TrimSuffix(rest, ")"), ":")
		if hasColumn {
			if _, err := strconv.Atoi(column); err != nil {
				continue
			}
		}
		line, err := strconv.Atoi(number)
		if err != nil {
			continue
		}
		idx := sort.Search(len(origins), func(i int) bool { return origins[i].Line > line }) - 1
		if idx < 0 {
			continue
		}
		origin := origins[idx]
		lines[i] = frame[:pos] + origin.File + ":" + strconv.Itoa(line-origin.Line+1) + rest[len(number):]
	}
	return strings.Join(lines, "\n")
}
