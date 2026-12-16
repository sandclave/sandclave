package script

import "testing"

func TestStandardToolOptIn(t *testing.T) {
	for src, want := range map[string]bool{
		`tool.def({name:"x"})`:                  false,
		`// tool.use("files")`:                  false,
		`"tool.builtin('files.read')"`:          false,
		`/* tool.set(["files.read"]) */`:        false,
		`tools.set([])`:                         false,
		`const view = tool.set([])`:             true,
		`tool /* catalog */ . use("files")`:     true,
		`const read=tool.builtin("files.read")`: true,
	} {
		if usesStandardTools(src) != want {
			t.Errorf("wrong library detection for %s", src)
		}
	}
}
