package netstack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// parseTLSSNI extracts the server_name (SNI) hostname from a TLS ClientHello
// record if present.
func parseTLSSNI(buf []byte) (string, bool) {
	// TLS record header (5 bytes): ContentType(1)=0x16, Version(2)=0x03xx, Length(2)
	if len(buf) < 9 || buf[0] != 0x16 || buf[1] != 0x03 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	end := 5 + recLen
	if end > len(buf) {
		end = len(buf)
	}
	if end < 9 {
		return "", false
	}
	// Handshake header: Type(1)=0x01 ClientHello, Length(3)
	if buf[5] != 0x01 {
		return "", false
	}
	pos := 9 // skip handshake header
	// ClientVersion (2) + Random (32) = 34 bytes
	if pos+34 > end {
		return "", false
	}
	pos += 34

	// SessionID length (1 byte) + bytes
	if pos+1 > end {
		return "", false
	}
	sidLen := int(buf[pos])
	pos += 1 + sidLen
	if pos+2 > end {
		return "", false
	}

	// CipherSuites length (2 bytes) + bytes
	csLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > end {
		return "", false
	}

	// CompressionMethods length (1 byte) + bytes
	compLen := int(buf[pos])
	pos += 1 + compLen
	if pos+2 > end {
		return "", false
	}

	// Extensions length (2 bytes)
	extTotal := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		extEnd = end
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(buf[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return "", false
		}
		if extType == 0x0000 { // server_name
			return parseSNIExtension(buf[pos : pos+extLen])
		}
		pos += extLen
	}
	return "", false
}

func parseSNIExtension(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	pos := 2
	end := pos + listLen
	if end > len(data) {
		end = len(data)
	}
	for pos+3 <= end {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return "", false
		}
		if nameType == 0x00 && nameLen > 0 { // host_name
			return strings.TrimSpace(string(data[pos : pos+nameLen])), true
		}
		pos += nameLen
	}
	return "", false
}

type peekKind int

const (
	peekUnknown peekKind = iota
	peekTLS
	peekHTTP
)

type httpBodyMode int

const (
	httpBodyNone httpBodyMode = iota
	httpBodyContentLength
	httpBodyChunked
)

type httpPeekResult struct {
	host       string
	headers    []byte
	extra      []byte
	bodyMode   httpBodyMode
	contentLen int64
}

var httpMethods = map[string]bool{
	"GET":     true,
	"POST":    true,
	"PUT":     true,
	"DELETE":  true,
	"HEAD":    true,
	"OPTIONS": true,
	"PATCH":   true,
	"CONNECT": true,
	"TRACE":   true,
}

func isValidHTTPHostToken(val string) (string, bool) {
	if val == "" || strings.ContainsAny(val, " \t\r\n\x00@/\\") {
		return "", false
	}
	host := val
	if h, port, err := net.SplitHostPort(val); err == nil {
		if port == "" {
			return "", false
		}
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return "", false
			}
		}
		host = h
	} else if strings.Count(val, ":") > 0 && !(strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]")) {
		return "", false
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", false
	}
	return host, true
}

// parseHTTPHostAndFrame validates a plaintext HTTP/1.x request header block,
// extracts the unique host, enforces unambiguous framing, and rewrites the
// headers with Connection: close so subsequent keep-alive requests cannot
// bypass host ACL inspection.
func parseHTTPHostAndFrame(buf []byte) (httpPeekResult, bool) {
	isMethodPrefix := false
	for m := range httpMethods {
		if len(buf) > len(m) && bytes.HasPrefix(buf, []byte(m+" ")) {
			isMethodPrefix = true
			break
		}
	}
	if !isMethodPrefix {
		return httpPeekResult{}, false
	}

	hdrEnd := bytes.Index(buf, []byte("\r\n\r\n"))
	if hdrEnd < 0 {
		return httpPeekResult{}, false
	}
	if lfEnd := bytes.Index(buf, []byte("\n\n")); lfEnd >= 0 && lfEnd < hdrEnd {
		return httpPeekResult{}, false
	}
	rawHdr := buf[:hdrEnd]
	// Reject bare CR or bare LF inside the header block.
	for i := 0; i < len(rawHdr); i++ {
		if rawHdr[i] == '\r' && (i+1 >= len(rawHdr) || rawHdr[i+1] != '\n') {
			return httpPeekResult{}, false
		}
		if rawHdr[i] == '\n' && (i == 0 || rawHdr[i-1] != '\r') {
			return httpPeekResult{}, false
		}
	}

	lines := strings.Split(string(rawHdr), "\r\n")
	if len(lines) == 0 {
		return httpPeekResult{}, false
	}
	reqParts := strings.Split(lines[0], " ")
	if len(reqParts) != 3 {
		return httpPeekResult{}, false
	}
	method, target, version := reqParts[0], reqParts[1], reqParts[2]
	if !httpMethods[method] || (version != "HTTP/1.0" && version != "HTTP/1.1") {
		return httpPeekResult{}, false
	}

	var targetHost string
	if method == "CONNECT" {
		h, ok := isValidHTTPHostToken(target)
		if !ok {
			return httpPeekResult{}, false
		}
		targetHost = h
	} else if strings.Contains(target, "://") || (!strings.HasPrefix(target, "/") && target != "*") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return httpPeekResult{}, false
		}
		h, ok := isValidHTTPHostToken(u.Host)
		if !ok {
			return httpPeekResult{}, false
		}
		targetHost = h
	}

	var hostHeader string
	hostCount := 0
	var clVal int64 = -1
	hasCL := false
	hasTE := false
	isChunked := false
	var keptHeaders []string

	for _, line := range lines[1:] {
		if line == "" {
			return httpPeekResult{}, false
		}
		if line[0] == ' ' || line[0] == '\t' {
			// Reject obs-fold.
			return httpPeekResult{}, false
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return httpPeekResult{}, false
		}
		name := line[:colon]
		if strings.ContainsAny(name, " \t") {
			return httpPeekResult{}, false
		}
		val := strings.TrimSpace(line[colon+1:])
		lowerName := strings.ToLower(name)
		switch lowerName {
		case "host":
			hostCount++
			if hostCount > 1 {
				return httpPeekResult{}, false
			}
			h, ok := isValidHTTPHostToken(val)
			if !ok {
				return httpPeekResult{}, false
			}
			hostHeader = h
			keptHeaders = append(keptHeaders, line)
		case "content-length":
			if val == "" {
				return httpPeekResult{}, false
			}
			for i := 0; i < len(val); i++ {
				if val[i] < '0' || val[i] > '9' {
					return httpPeekResult{}, false
				}
			}
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return httpPeekResult{}, false
			}
			if hasCL && n != clVal {
				return httpPeekResult{}, false
			}
			hasCL = true
			clVal = n
			keptHeaders = append(keptHeaders, line)
		case "transfer-encoding":
			hasTE = true
			if strings.EqualFold(val, "chunked") {
				isChunked = true
			} else {
				return httpPeekResult{}, false
			}
			keptHeaders = append(keptHeaders, line)
		case "connection", "proxy-connection", "keep-alive":
			// Strip keep-alive headers; we inject Connection: close below.
		default:
			keptHeaders = append(keptHeaders, line)
		}
	}

	if hasCL && hasTE {
		return httpPeekResult{}, false
	}

	finalHost := hostHeader
	if targetHost != "" {
		if hostHeader != "" && !strings.EqualFold(targetHost, hostHeader) {
			return httpPeekResult{}, false
		}
		finalHost = targetHost
	} else if hostCount != 1 {
		return httpPeekResult{}, false
	}

	bodyMode := httpBodyNone
	var contentLen int64
	if isChunked {
		bodyMode = httpBodyChunked
	} else if hasCL && clVal > 0 {
		bodyMode = httpBodyContentLength
		contentLen = clVal
	}

	var out bytes.Buffer
	out.WriteString(lines[0])
	out.WriteString("\r\n")
	for _, h := range keptHeaders {
		out.WriteString(h)
		out.WriteString("\r\n")
	}
	if method != "CONNECT" {
		out.WriteString("Connection: close\r\n")
	}
	out.WriteString("\r\n")

	return httpPeekResult{
		host:       finalHost,
		headers:    out.Bytes(),
		extra:      buf[hdrEnd+4:],
		bodyMode:   bodyMode,
		contentLen: contentLen,
	}, true
}

// parseHTTPHost extracts the hostname (without port) from a plaintext HTTP/1.x
// request header block.
func parseHTTPHost(buf []byte) (string, bool) {
	res, ok := parseHTTPHostAndFrame(buf)
	return res.host, ok
}

// extractRequestedHost inspects an initial egress payload for TLS SNI or HTTP
// Host header hostnames.
func extractRequestedHost(buf []byte) (string, peekKind, httpPeekResult, bool) {
	if sni, ok := parseTLSSNI(buf); ok {
		return sni, peekTLS, httpPeekResult{}, true
	}
	if res, ok := parseHTTPHostAndFrame(buf); ok {
		return res.host, peekHTTP, res, true
	}
	return "", peekUnknown, httpPeekResult{}, false
}

// formatChunkSize parses one hex chunk-size line (ignoring optional ;ext).
func parseChunkSizeLine(line []byte) (int64, bool) {
	s := string(bytes.TrimSuffix(line, []byte("\r")))
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = s[:semi]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 16, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

var _ = fmt.Sprintf
