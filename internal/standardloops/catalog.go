// Package standardloops provides the trusted embedded sandclave:loops/v1 package.
package standardloops

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

// Specifier is the canonical import specifier for v1 standard loops.
const Specifier = "sandclave:loops/v1"

// BindingName is the internal lexical binding emitted by scriptpkg for standard loops.
const BindingName = "__sandclave_loops_v1"

//go:embed library.ts.tmpl
var libraryTemplate string

//go:embed chat_body.ts
var chatBody string

//go:embed descriptor.json
var descriptorJSON string

//go:embed standard_loops.d.ts
var dtsSource string

func normalizeLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// Descriptor describes the compile-time constraints and defaults of sandclave:loops/v1.
type Descriptor struct {
	Specifier string   `json:"specifier"`
	Version   int      `json:"version"`
	Methods   []string `json:"methods"`
	Defaults  struct {
		MaxToolRounds int `json:"maxToolRounds"`
		MaxToolCalls  int `json:"maxToolCalls"`
	} `json:"defaults"`
	Bounds struct {
		MaxToolRounds struct {
			Min int `json:"min"`
			Max int `json:"max"`
		} `json:"maxToolRounds"`
		MaxToolCalls struct {
			Min int `json:"min"`
			Max int `json:"max"`
		} `json:"maxToolCalls"`
	} `json:"bounds"`
	ResultLimits struct {
		PerResultBytes int `json:"perResultBytes"`
		TotalBytes     int `json:"totalBytes"`
	} `json:"resultLimits"`
	OptionKeys     []string            `json:"optionKeys"`
	FailureReasons []string            `json:"failureReasons"`
	Requirements   map[string][]string `json:"requirements"`
	Groups         map[string][]string `json:"groups"`
}

var (
	// ChatBody is the canonical chat wrapper template with substitution markers.
	ChatBody = normalizeLF(chatBody)

	// DescriptorJSON is the LF-normalized JSON descriptor.
	DescriptorJSON = normalizeLF(descriptorJSON)

	// DTS is the LF-normalized ambient TypeScript declaration for sandclave:loops/v1.
	DTS = normalizeLF(dtsSource)

	// Digest is the deterministic SHA-256 hash over the fixed ordered LF-normalized assets.
	Digest = computeDigest()

	// Source is the assembled JS/TS implementation injected when sandclave:loops/v1 is imported.
	Source = assemble()
)

func computeDigest() string {
	combined := normalizeLF(libraryTemplate) + "\n---\n" + ChatBody + "\n---\n" + DescriptorJSON + "\n---\n" + DTS
	return fmt.Sprintf("%x", sha256.Sum256([]byte(combined)))
}

func assemble() string {
	var parsed Descriptor
	if err := json.Unmarshal([]byte(DescriptorJSON), &parsed); err != nil {
		panic(fmt.Sprintf("standardloops: invalid descriptor.json: %v", err))
	}
	compactDesc, err := json.Marshal(parsed)
	if err != nil {
		panic(err)
	}
	// Studio expands the same inbox and egress policy with a literal turn
	// call. At runtime onText dispatches the selected callback instead.
	expandedChat := strings.ReplaceAll(strings.TrimRight(ChatBody, "\n"),
		"/*__LOOPS_BINDING__*/.turn(msg.text/*__LOOPS_OPTS_ARG__*/)", "handler(msg)")
	return strings.NewReplacer(
		"/*DESCRIPTOR*/", string(compactDesc),
		"/*CHAT_BODY*/", expandedChat,
	).Replace(normalizeLF(libraryTemplate))
}
