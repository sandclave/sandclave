package adminapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/looptest"
)

func (u *UI) handleStudioScenarioPut(w http.ResponseWriter, r *http.Request) {
	if cellIDFromReq(r) != "" {
		writeErr(w, http.StatusForbidden, "host scenarios are unavailable in cells")
		return
	}
	_, ws, ok := u.studioReady(w)
	if !ok {
		return
	}
	name, id := r.PathValue("name"), r.PathValue("id")
	var req struct {
		YAML     string `json:"yaml"`
		Revision string `json:"revision"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*studio.MaxScenarioBytes)).Decode(&req); err != nil || !agentNameRe.MatchString(name) || !agentNameRe.MatchString(id) {
		writeErr(w, 400, "invalid agent or scenario")
		return
	}
	sc, err := looptest.Load([]byte(req.YAML))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if sc.Loop != "" || sc.LoopSource != "" || sc.Packages != nil || sc.Agent != "" && sc.Agent != name {
		writeErr(w, 400, "use this agent's configured loop and packages")
		return
	}
	if sc.Agent == "" {
		req.YAML = fmt.Sprintf("agent: %q\n", name) + strings.TrimPrefix(strings.ReplaceAll(req.YAML, "\r\n", "\n"), "---\n")
	}
	if _, err := looptest.Load([]byte(req.YAML)); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	u.studioWrites.Lock()
	defer u.studioWrites.Unlock()
	if !ws.PersistedFor(name, false) {
		writeErr(w, 409, "save the agent before saving a scenario")
		return
	}
	saved, err := ws.SaveScenario(name, id, req.YAML, req.Revision)
	if errors.Is(err, studio.ErrConflict) || errors.Is(err, studio.ErrNotManaged) {
		writeErr(w, 409, "scenario changed or is unmanaged; export your edits before reloading")
		return
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, saved)
}
