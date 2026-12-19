package cells

import (
	"regexp"
	"strings"
)

var (
	cellIDRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)
	resourceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	envRefRe       = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}`)
)

const (
	cellPrefix       = "cell:"
	systemCredPrefix = "cell_sys:"
	tgmPrefix        = "tgm:"
	genericChPrefix  = "cellch:"
)

// ValidID reports whether id is a legal cell identifier (lowercase alphanumeric,
// underscore, hyphen; 2-63 chars). Slashes, colons, pipes, and dots are rejected
// so cell IDs can never collide with internal namespace delimiters.
func ValidID(id string) bool {
	return cellIDRe.MatchString(id)
}

// ValidResourceName reports whether name is safe for a cell-owned agent, model,
// safety profile, memory profile, channel, or package. Slashes, colons, and
// pipes are disallowed so internal qualification stays unambiguous.
func ValidResourceName(name string) bool {
	if name == "." || name == ".." {
		return false
	}
	return resourceNameRe.MatchString(name)
}

// Qualify returns the process-internal namespaced key for a cell resource.
func Qualify(cellID, name string) string {
	return cellPrefix + cellID + "/" + name
}

// ParseQualified splits "cell:<cellID>/<name>" into (cellID, name, true).
func ParseQualified(s string) (cellID, name string, ok bool) {
	if !strings.HasPrefix(s, cellPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(s, cellPrefix)
	idx := strings.IndexByte(rest, '/')
	if idx <= 0 || idx >= len(rest)-1 {
		return "", "", false
	}
	cid, res := rest[:idx], rest[idx+1:]
	if !ValidID(cid) {
		return "", "", false
	}
	return cid, res, true
}

// IsCellQualified reports whether s belongs to the given cellID.
func IsCellQualified(s, cellID string) bool {
	cid, _, ok := ParseQualified(s)
	return ok && cid == cellID
}

// StripPrefix removes "cell:<cellID>/" if present.
func StripPrefix(s, cellID string) string {
	return strings.TrimPrefix(s, cellPrefix+cellID+"/")
}

// CredBucket returns the user-visible encrypted credential bucket for cellID.
func CredBucket(cellID string) string {
	return cellPrefix + cellID
}

// SystemCredBucket returns the internal encrypted secret bucket used for a
// cell's model API keys and managed channel bot tokens/secrets. It is isolated
// from the user-visible Credentials UI.
func SystemCredBucket(cellID string) string {
	return systemCredPrefix + cellID
}

// TenantID returns the core-owned tenant stamp attributed to a cell's turns.
func TenantID(cellID string) string {
	return cellPrefix + cellID
}

// ChannelName returns the gateway channel identifier for a managed Telegram bot.
func ChannelName(cellID, channelID string) string {
	return tgmPrefix + cellID + ":" + channelID
}

// ParseTelegramChannel extracts (cellID, channelID) from "tgm:<cellID>:<channelID>".
func ParseTelegramChannel(ch string) (cellID, channelID string, ok bool) {
	return parsePrefixedChannel(ch, tgmPrefix)
}

// GenericChannelName returns the gateway channel identifier for a non-Telegram
// (or polling Telegram) virtual-cell channel.
func GenericChannelName(cellID, channelID string) string {
	return genericChPrefix + cellID + ":" + channelID
}

// ParseGenericChannel extracts (cellID, channelID) from "cellch:<cellID>:<channelID>".
func ParseGenericChannel(ch string) (cellID, channelID string, ok bool) {
	return parsePrefixedChannel(ch, genericChPrefix)
}

// ParseAnyChannel extracts (cellID, channelID) from either "tgm:" or "cellch:".
func ParseAnyChannel(ch string) (cellID, channelID string, ok bool) {
	if cid, id, ok := ParseTelegramChannel(ch); ok {
		return cid, id, true
	}
	return ParseGenericChannel(ch)
}

func parsePrefixedChannel(ch, prefix string) (cellID, channelID string, ok bool) {
	if !strings.HasPrefix(ch, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(ch, prefix)
	idx := strings.IndexByte(rest, ':')
	if idx <= 0 || idx >= len(rest)-1 {
		return "", "", false
	}
	cid, id := rest[:idx], rest[idx+1:]
	if !ValidID(cid) {
		return "", "", false
	}
	return cid, id, true
}

// HasEnvRef reports whether s contains a host environment variable reference
// (${VAR}) which virtual cells are forbidden from expanding.
func HasEnvRef(s string) bool {
	return envRefRe.MatchString(s)
}
