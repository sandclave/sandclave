package standardloops

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalogAndAssets(t *testing.T) {
	if Specifier != "sandclave:loops/v1" {
		t.Fatalf("unexpected Specifier: %q", Specifier)
	}
	if len(Digest) != 64 {
		t.Fatalf("expected 64-char sha256 digest, got %q", Digest)
	}
	if Digest != computeDigest() {
		t.Fatalf("Digest is not deterministic")
	}

	var desc Descriptor
	if err := json.Unmarshal([]byte(DescriptorJSON), &desc); err != nil {
		t.Fatalf("unmarshal DescriptorJSON: %v", err)
	}
	if desc.Specifier != Specifier || desc.Version != 1 {
		t.Fatalf("unexpected descriptor header: %+v", desc)
	}
	if desc.Defaults.MaxToolRounds != 3 || desc.Defaults.MaxToolCalls != 8 {
		t.Fatalf("unexpected defaults: %+v", desc.Defaults)
	}
	if desc.Bounds.MaxToolRounds.Min != 1 || desc.Bounds.MaxToolRounds.Max != 8 {
		t.Fatalf("unexpected maxToolRounds bounds: %+v", desc.Bounds.MaxToolRounds)
	}
	if desc.Bounds.MaxToolCalls.Min != 1 || desc.Bounds.MaxToolCalls.Max != 32 {
		t.Fatalf("unexpected maxToolCalls bounds: %+v", desc.Bounds.MaxToolCalls)
	}
	if desc.ResultLimits.PerResultBytes != 16384 || desc.ResultLimits.TotalBytes != 65536 {
		t.Fatalf("unexpected result limits: %+v", desc.ResultLimits)
	}

	apiDTSPath := filepath.Join("..", "..", "api", "ts", "standard_loops.d.ts")
	apiDTSBytes, err := os.ReadFile(apiDTSPath)
	if err != nil {
		t.Fatalf("read %s: %v", apiDTSPath, err)
	}
	if normalizeLF(string(apiDTSBytes)) != DTS {
		t.Fatalf("api/ts/standard_loops.d.ts drifted from internal/standardloops/standard_loops.d.ts")
	}

	if !strings.Contains(Source, "const "+BindingName+" = (() => {") {
		t.Fatalf("Source missing lexical binding %s", BindingName)
	}
	if strings.Contains(Source, "/*DESCRIPTOR*/") || strings.Contains(Source, "/*CHAT_BODY*/") || strings.Contains(Source, "/*__LOOPS_") {
		t.Fatalf("Source still has unreplaced template markers")
	}
	if strings.Join(desc.Methods, ",") != "chat,onText,turn,assistant,respond,context,history,remember,agent,plan,execute,events,dispatch,worker,delegate,router,route,schedule,workflow,recall,evaluate,review,batch,retry,researcher,supervisor,monitor,reviewer" {
		t.Fatalf("unexpected standard loops methods: %v", desc.Methods)
	}
	for _, method := range desc.Methods {
		if !strings.Contains(DTS, "readonly "+method+":") {
			t.Errorf("missing declaration for loops.%s", method)
		}
	}
}

func TestLearningGroupsCoverAllMethodsOnce(t *testing.T) {
	var desc Descriptor
	if err := json.Unmarshal([]byte(DescriptorJSON), &desc); err != nil {
		t.Fatal(err)
	}
	grouped := map[string]int{}
	for _, methods := range desc.Groups {
		for _, m := range methods {
			grouped[m]++
		}
	}
	for _, m := range desc.Methods {
		if grouped[m] != 1 {
			t.Errorf("%s appears in %d groups", m, grouped[m])
		}
	}
	if len(grouped) != len(desc.Methods) {
		t.Fatal("unknown method in groups")
	}
	for m := range desc.Requirements {
		if grouped[m] != 1 {
			t.Errorf("unknown method %s", m)
		}
	}
	if strings.Join(desc.Requirements["schedule"], ",") != "session.state,scheduler" {
		t.Fatal("schedule needs state and scheduler")
	}
}
