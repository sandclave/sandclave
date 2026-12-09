// Package nixpkg implements a worker-side, binary-cache-only Nix (nixpkgs)
// package engine, declarative package validation/policy, Debian apt->nixpkgs
// translation hints, and POSIX read-only apt-get interception shims.
package nixpkg

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// DefaultMaxPackages is the default upper bound on distinct packages in a
// single resolved Nix profile when no tighter or looser limit is configured.
const DefaultMaxPackages = 32

const maxPackageNameLen = 128

var (
	attrRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+-]*(?:\.[A-Za-z0-9][A-Za-z0-9_+-]*){0,2}$`)
	patternRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+-]*(?:\.[A-Za-z0-9][A-Za-z0-9_+-]*){0,2}(?:\.\*)?$`)
)

// aptToNixMap maps common Debian/Ubuntu apt package names to their nixpkgs
// attribute equivalents. Sorted keys are used both by Go translation helpers
// and to generate the POSIX case block in the apt-get/apt interception shim.
var aptToNixMap = map[string][]string{
	"7zip":                 {"p7zip"},
	"build-essential":      {"gcc", "gnumake", "binutils"},
	"bzip2":                {"bzip2"},
	"ca-certificates":      {"cacert"},
	"clang":                {"clang"},
	"cmake":                {"cmake"},
	"curl":                 {"curl"},
	"default-mysql-client": {"mariadb.client"},
	"dnsutils":             {"dig"},
	"fd-find":              {"fd"},
	"ffmpeg":               {"ffmpeg"},
	"g++":                  {"gcc"},
	"gcc":                  {"gcc"},
	"git":                  {"git"},
	"git-core":             {"git"},
	"golang":               {"go"},
	"golang-go":            {"go"},
	"graphviz":             {"graphviz"},
	"htop":                 {"htop"},
	"imagemagick":          {"imagemagick"},
	"jq":                   {"jq"},
	"libffi-dev":           {"libffi"},
	"libpq-dev":            {"postgresql"},
	"libsqlite3-dev":       {"sqlite"},
	"libssl-dev":           {"openssl"},
	"libxml2-dev":          {"libxml2"},
	"libxslt1-dev":         {"libxslt"},
	"lsof":                 {"lsof"},
	"make":                 {"gnumake"},
	"netcat-openbsd":       {"netcat-openbsd"},
	"netcat-traditional":   {"netcat-openbsd"},
	"ninja-build":          {"ninja"},
	"nodejs":               {"nodejs"},
	"npm":                  {"nodejs"},
	"openssh-client":       {"openssh"},
	"p7zip-full":           {"p7zip"},
	"pandoc":               {"pandoc"},
	"pkg-config":           {"pkg-config"},
	"poppler-utils":        {"poppler_utils"},
	"postgresql-client":    {"postgresql"},
	"protobuf-compiler":    {"protobuf"},
	"python3":              {"python3"},
	"python3-dev":          {"python3"},
	"python3-numpy":        {"python3Packages.numpy"},
	"python3-pandas":       {"python3Packages.pandas"},
	"python3-pil":          {"python3Packages.pillow"},
	"python3-pip":          {"python3", "python3Packages.pip"},
	"python3-requests":     {"python3Packages.requests"},
	"python3-scipy":        {"python3Packages.scipy"},
	"python3-venv":         {"python3"},
	"python3-yaml":         {"python3Packages.pyyaml"},
	"ripgrep":              {"ripgrep"},
	"rsync":                {"rsync"},
	"sqlite3":              {"sqlite"},
	"strace":               {"strace"},
	"tesseract-ocr":        {"tesseract"},
	"tmux":                 {"tmux"},
	"tree":                 {"tree"},
	"unzip":                {"unzip"},
	"vim":                  {"vim"},
	"vim-tiny":             {"vim"},
	"wget":                 {"wget"},
	"xz-utils":             {"xz"},
	"zip":                  {"zip"},
	"zlib1g-dev":           {"zlib"},
}

// ValidatePackage validates a single nixpkgs attribute name (for example "jq",
// "python3Packages.numpy", or "nodePackages.typescript").
func ValidatePackage(name string) (string, error) {
	s := strings.TrimSpace(name)
	if s == "" {
		return "", fmt.Errorf("nixpkg: package name cannot be empty")
	}
	if len(s) > maxPackageNameLen {
		return "", fmt.Errorf("nixpkg: package name %q exceeds %d characters", s, maxPackageNameLen)
	}
	if strings.HasPrefix(s, "-") || strings.Contains(s, "..") || !attrRE.MatchString(s) {
		return "", fmt.Errorf("nixpkg: invalid package attribute %q (expected nixpkgs attribute such as jq or python3Packages.numpy)", s)
	}
	return s, nil
}

// NormalizePackages validates, deduplicates, sorts, and bounds a list of
// nixpkgs attribute names. maxCount <= 0 uses DefaultMaxPackages.
func NormalizePackages(pkgs []string, maxCount int) ([]string, error) {
	if maxCount <= 0 {
		maxCount = DefaultMaxPackages
	}
	if len(pkgs) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(pkgs))
	out := make([]string, 0, len(pkgs))
	for _, raw := range pkgs {
		v, err := ValidatePackage(raw)
		if err != nil {
			return nil, err
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	if len(out) > maxCount {
		return nil, fmt.Errorf("nixpkg: %d packages requested, which exceeds max_packages (%d)", len(out), maxCount)
	}
	return out, nil
}

// ValidatePattern validates an allow/deny package pattern (an exact attribute
// or a trailing ".*" prefix wildcard such as "python3Packages.*").
func ValidatePattern(pat string) error {
	s := strings.TrimSpace(pat)
	if s == "" {
		return fmt.Errorf("nixpkg: package pattern cannot be empty")
	}
	if len(s) > maxPackageNameLen {
		return fmt.Errorf("nixpkg: package pattern %q exceeds %d characters", s, maxPackageNameLen)
	}
	if strings.HasPrefix(s, "-") || strings.Contains(s, "..") || !patternRE.MatchString(s) {
		return fmt.Errorf("nixpkg: invalid package pattern %q", s)
	}
	return nil
}

func matchPattern(pkg, pat string) bool {
	p := strings.TrimSpace(pat)
	if p == "" {
		return false
	}
	if strings.HasSuffix(p, ".*") {
		prefix := strings.TrimSuffix(p, "*")
		return strings.HasPrefix(pkg, prefix)
	}
	return pkg == p
}

// CheckPolicy enforces optional allow and deny package patterns against pkgs.
// Deny rules always win over allow rules.
func CheckPolicy(pkgs, allow, deny []string) error {
	for _, pkg := range pkgs {
		for _, d := range deny {
			if matchPattern(pkg, d) {
				return fmt.Errorf("nixpkg: package %q is denied by policy (%s)", pkg, strings.TrimSpace(d))
			}
		}
		if len(allow) > 0 {
			ok := false
			for _, a := range allow {
				if matchPattern(pkg, a) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("nixpkg: package %q is not in allow_packages policy", pkg)
			}
		}
	}
	return nil
}

// SuggestForApt returns the curated nixpkgs attribute suggestions for a Debian
// apt package name, if known.
func SuggestForApt(aptPkg string) ([]string, bool) {
	key := strings.TrimSpace(aptPkg)
	if i := strings.IndexAny(key, "=/"); i >= 0 {
		key = key[:i]
	}
	vals, ok := aptToNixMap[key]
	if !ok {
		return nil, false
	}
	return append([]string(nil), vals...), true
}

// AptHints returns suggestions for any requested package name that matches a
// Debian apt alias whose nixpkgs equivalent differs from [name].
func AptHints(pkgs []string) map[string][]string {
	var hints map[string][]string
	for _, raw := range pkgs {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		mapped, ok := SuggestForApt(name)
		if !ok {
			continue
		}
		if len(mapped) == 1 && mapped[0] == name {
			continue
		}
		if hints == nil {
			hints = make(map[string][]string)
		}
		hints[name] = mapped
	}
	return hints
}

// TranslateAptPackages replaces known differing Debian apt package names in
// pkgs with their nixpkgs attribute equivalents, returning the resulting slice
// and a map of original name -> translated nixpkgs attributes.
func TranslateAptPackages(pkgs []string) ([]string, map[string][]string) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(pkgs))
	var translated map[string][]string
	for _, raw := range pkgs {
		name := strings.TrimSpace(raw)
		if mapped, ok := SuggestForApt(name); ok && !(len(mapped) == 1 && mapped[0] == name) {
			if translated == nil {
				translated = make(map[string][]string)
			}
			translated[name] = mapped
			out = append(out, mapped...)
			continue
		}
		out = append(out, raw)
	}
	return out, translated
}

func sortedAptMapKeys() []string {
	keys := make([]string, 0, len(aptToNixMap))
	for k := range aptToNixMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
