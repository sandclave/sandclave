package script

import (
	"strings"
	"testing"
)

func TestSourceMapIgnoresUnrelatedText(t *testing.T) {
	body := "const n = 42;\n"
	src := "// af-prelude-version: 2\n" + SourceHeader([]SourceOrigin{{File: "worker.ts", Line: 3}}, body) + "\n" + body
	for _, stale := range []string{
		src + "throw new Error();",
		strings.Replace(src, "worker.ts", "other.ts", 1),
		"// af-prelude-version: 2\n// sandclave-sources: not a map\n",
	} {
		if readSources(stale) != nil {
			t.Fatalf("accepted invalid source table in %q", stale)
		}
	}
	origins := readSources(src)
	const prefix = "Error: at draft.ts:3:7\n    at unrelated (other.ts:3:7)\n    at draft.ts:3:7 in customer text\n"
	if got := origins.remap("draft.ts", prefix+"    at run (draft.ts:3:7)"); got != prefix+"    at run (worker.ts:1:7)" {
		t.Fatalf("incorrect frame mapping: %s", got)
	}
}
