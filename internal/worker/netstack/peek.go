package netstack

import (
	"bytes"
	"encoding/binary"
	"net"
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

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

// parseHTTPHost extracts the hostname (without port) from a plaintext HTTP/1.x
// request header block.
func parseHTTPHost(buf []byte) (string, bool) {
	isHTTP := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(buf, m) {
			isHTTP = true
			break
		}
	}
	if !isHTTP {
		return "", false
	}
	lines := bytes.Split(buf, []byte("\n"))
	for i := 1; i < len(lines); i++ {
		line := strings.TrimSpace(string(lines[i]))
		if line == "" {
			break
		}
		if len(line) >= 5 && strings.EqualFold(line[:5], "host:") {
			val := strings.TrimSpace(line[5:])
			if val == "" {
				return "", false
			}
			if h, _, err := net.SplitHostPort(val); err == nil {
				return strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"), true
			}
			return strings.TrimSuffix(strings.TrimPrefix(val, "["), "]"), true
		}
	}
	return "", false
}

// extractRequestedHost inspects an initial egress payload for TLS SNI or HTTP
// Host header hostnames.
func extractRequestedHost(buf []byte) (string, bool) {
	if sni, ok := parseTLSSNI(buf); ok {
		return sni, true
	}
	if host, ok := parseHTTPHost(buf); ok {
		return host, true
	}
	return "", false
}
