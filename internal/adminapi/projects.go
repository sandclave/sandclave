package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/studio"
)

type studioProjectRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Packages    []string `json:"packages,omitempty"`
	Prompts     []string `json:"prompts,omitempty"`
}

type studioProjectView struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	Packages      []string `json:"packages"`
	Prompts       []string `json:"prompts"`
	Agents        []string `json:"agents"`
	SpawnProfiles []string `json:"spawn_profiles"`
	UpdatedAt     int64    `json:"updated_at,omitempty"`
}

func (u *UI) hostProjectMembers(ws *studio.Workspace) (agentsByProj, spawnsByProj map[string][]string) {
	agentsByProj = map[string][]string{}
	spawnsByProj = map[string][]string{}

	seenAgent := map[string]bool{}
	if u.deps.Agents != nil {
		for name := range u.deps.Agents.Agents() {
			if strings.HasPrefix(name, "__spawn__") || strings.HasPrefix(name, "spawn:") {
				continue
			}
			seenAgent[name] = true
			proj := ""
			if applied, ok := u.studioAppliedAgent(name); ok && applied.Project != "" {
				proj = applied.Project
			} else if u.deps.Cfg != nil {
				if ca, ok := u.deps.Cfg.Agents[name]; ok && ca.Project != "" {
					proj = ca.Project
				}
			}
			if proj == "" && ws != nil && ws.PersistedFor(name, false) {
				if pa, _, _, _, _, _, err := ws.LoadFor(name, false); err == nil {
					proj = pa.Project
				}
			}
			if proj != "" {
				agentsByProj[proj] = append(agentsByProj[proj], name)
			}
		}
	}
	if u.deps.Cfg != nil {
		for name, a := range u.deps.Cfg.Agents {
			if seenAgent[name] || a.Project == "" {
				continue
			}
			agentsByProj[a.Project] = append(agentsByProj[a.Project], name)
		}
	}

	seenSpawn := map[string]bool{}
	addSpawn := func(name, proj string) {
		if name == "" || strings.HasPrefix(name, "cell:") || seenSpawn[name] {
			return
		}
		seenSpawn[name] = true
		if proj != "" {
			spawnsByProj[proj] = append(spawnsByProj[proj], name)
		}
	}
	u.mu.Lock()
	for name, sp := range u.studioAppliedSpawn {
		addSpawn(name, sp.Project)
	}
	u.mu.Unlock()
	if u.deps.Cfg != nil {
		for name, sp := range u.deps.Cfg.Profiles.Agent {
			addSpawn(name, sp.Project)
		}
	}
	if ws != nil && u.deps.Agents != nil {
		for _, name := range u.deps.Agents.SpawnProfiles() {
			if strings.HasPrefix(name, "cell:") || seenSpawn[name] {
				continue
			}
			proj := ""
			if ws.PersistedFor(name, true) {
				if pa, _, _, _, _, _, err := ws.LoadFor(name, true); err == nil {
					proj = pa.Project
				}
			}
			addSpawn(name, proj)
		}
	}
	for k := range agentsByProj {
		sort.Strings(agentsByProj[k])
	}
	for k := range spawnsByProj {
		sort.Strings(spawnsByProj[k])
	}
	return agentsByProj, spawnsByProj
}

func (u *UI) cellProjectMembers(ctx context.Context, cellID string) (agentsByProj, spawnsByProj map[string][]string) {
	agentsByProj = map[string][]string{}
	spawnsByProj = map[string][]string{}
	if u.deps.Cells == nil {
		return agentsByProj, spawnsByProj
	}
	recs, err := u.deps.Cells.ListAgents(ctx, cellID)
	if err != nil {
		return agentsByProj, spawnsByProj
	}
	for _, rec := range recs {
		proj := rec.Project
		if proj == "" {
			var a config.Agent
			if yaml.Unmarshal([]byte(rec.AgentYAML), &a) == nil {
				proj = a.Project
			}
		}
		if proj == "" {
			continue
		}
		if rec.Spawn {
			spawnsByProj[proj] = append(spawnsByProj[proj], rec.Name)
		} else {
			agentsByProj[proj] = append(agentsByProj[proj], rec.Name)
		}
	}
	return agentsByProj, spawnsByProj
}

func makeProjectView(name, desc string, pkgs, prompts, agents, spawns []string, updated int64) studioProjectView {
	if pkgs == nil {
		pkgs = []string{}
	}
	if prompts == nil {
		prompts = []string{}
	}
	if agents == nil {
		agents = []string{}
	}
	if spawns == nil {
		spawns = []string{}
	}
	return studioProjectView{
		Name:          name,
		Description:   desc,
		Packages:      pkgs,
		Prompts:       prompts,
		Agents:        agents,
		SpawnProfiles: spawns,
		UpdatedAt:     updated,
	}
}

func (u *UI) handleStudioProjectsList(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cid); !ok {
			return
		}
		list, err := u.deps.Cells.ListProjects(r.Context(), cid)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		agentsByProj, spawnsByProj := u.cellProjectMembers(r.Context(), cid)
		out := make([]studioProjectView, 0, len(list))
		for _, p := range list {
			out = append(out, makeProjectView(p.Name, p.Description, p.Packages, p.Prompts, agentsByProj[p.Name], spawnsByProj[p.Name], p.UpdatedAt))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "projects": out})
		return
	}
	_, ws, ok := u.studioReady(w)
	if !ok {
		return
	}
	if u.deps.Projects == nil {
		writeErr(w, http.StatusServiceUnavailable, "studio projects store is not wired on this instance")
		return
	}
	list, err := u.deps.Projects.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	agentsByProj, spawnsByProj := u.hostProjectMembers(ws)
	out := make([]studioProjectView, 0, len(list))
	for _, p := range list {
		out = append(out, makeProjectView(p.Name, p.Description, p.Packages, p.Prompts, agentsByProj[p.Name], spawnsByProj[p.Name], p.UpdatedAt))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "projects": out})
}

func (u *UI) handleStudioProjectCreate(w http.ResponseWriter, r *http.Request) {
	var req studioProjectRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if cid := cellIDFromReq(r); cid != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cid); !ok {
			return
		}
		if _, err := u.deps.Cells.GetProject(r.Context(), cid, req.Name); err == nil {
			writeErr(w, http.StatusConflict, "project already exists")
			return
		}
		rec, err := u.deps.Cells.PutProject(r.Context(), cells.ProjectRecord{
			CellID:      cid,
			Name:        req.Name,
			Description: req.Description,
			Packages:    req.Packages,
			Prompts:     req.Prompts,
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		agentsByProj, spawnsByProj := u.cellProjectMembers(r.Context(), cid)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"project": makeProjectView(rec.Name, rec.Description, rec.Packages, rec.Prompts, agentsByProj[rec.Name], spawnsByProj[rec.Name], rec.UpdatedAt),
		})
		return
	}
	_, ws, ok := u.studioReady(w)
	if !ok {
		return
	}
	if u.deps.Projects == nil {
		writeErr(w, http.StatusServiceUnavailable, "studio projects store is not wired on this instance")
		return
	}
	if _, err := u.deps.Projects.Get(req.Name); err == nil {
		writeErr(w, http.StatusConflict, "project already exists")
		return
	}
	p, err := u.deps.Projects.Put(studio.Project{
		Name:        req.Name,
		Description: req.Description,
		Packages:    req.Packages,
		Prompts:     req.Prompts,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u.notifyConfigMutated("studio", "project created "+p.Name)
	agentsByProj, spawnsByProj := u.hostProjectMembers(ws)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"project": makeProjectView(p.Name, p.Description, p.Packages, p.Prompts, agentsByProj[p.Name], spawnsByProj[p.Name], p.UpdatedAt),
	})
}

func (u *UI) handleStudioProjectGet(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if cid := cellIDFromReq(r); cid != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cid); !ok {
			return
		}
		rec, err := u.deps.Cells.GetProject(r.Context(), cid, name)
		if err != nil {
			if errors.Is(err, cells.ErrNotFound) {
				writeErr(w, http.StatusNotFound, "project not found")
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		agentsByProj, spawnsByProj := u.cellProjectMembers(r.Context(), cid)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"project": makeProjectView(rec.Name, rec.Description, rec.Packages, rec.Prompts, agentsByProj[rec.Name], spawnsByProj[rec.Name], rec.UpdatedAt),
		})
		return
	}
	_, ws, ok := u.studioReady(w)
	if !ok {
		return
	}
	if u.deps.Projects == nil {
		writeErr(w, http.StatusServiceUnavailable, "studio projects store is not wired on this instance")
		return
	}
	p, err := u.deps.Projects.Get(name)
	if err != nil {
		if errors.Is(err, studio.ErrProjectNotFound) {
			writeErr(w, http.StatusNotFound, "project not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	agentsByProj, spawnsByProj := u.hostProjectMembers(ws)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"project": makeProjectView(p.Name, p.Description, p.Packages, p.Prompts, agentsByProj[p.Name], spawnsByProj[p.Name], p.UpdatedAt),
	})
}

func (u *UI) handleStudioProjectPut(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	var req studioProjectRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if name == "" {
		name = strings.TrimSpace(req.Name)
	}
	if cid := cellIDFromReq(r); cid != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cid); !ok {
			return
		}
		rec, err := u.deps.Cells.PutProject(r.Context(), cells.ProjectRecord{
			CellID:      cid,
			Name:        name,
			Description: req.Description,
			Packages:    req.Packages,
			Prompts:     req.Prompts,
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		agentsByProj, spawnsByProj := u.cellProjectMembers(r.Context(), cid)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"project": makeProjectView(rec.Name, rec.Description, rec.Packages, rec.Prompts, agentsByProj[rec.Name], spawnsByProj[rec.Name], rec.UpdatedAt),
		})
		return
	}
	_, ws, ok := u.studioReady(w)
	if !ok {
		return
	}
	if u.deps.Projects == nil {
		writeErr(w, http.StatusServiceUnavailable, "studio projects store is not wired on this instance")
		return
	}
	p, err := u.deps.Projects.Put(studio.Project{
		Name:        name,
		Description: req.Description,
		Packages:    req.Packages,
		Prompts:     req.Prompts,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u.notifyConfigMutated("studio", "project saved "+p.Name)
	agentsByProj, spawnsByProj := u.hostProjectMembers(ws)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"project": makeProjectView(p.Name, p.Description, p.Packages, p.Prompts, agentsByProj[p.Name], spawnsByProj[p.Name], p.UpdatedAt),
	})
}

func (u *UI) handleStudioProjectDelete(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if cid := cellIDFromReq(r); cid != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cid); !ok {
			return
		}
		if err := u.deps.Cells.DeleteProject(r.Context(), cid, name); err != nil {
			if errors.Is(err, cells.ErrNotFound) {
				writeErr(w, http.StatusNotFound, "project not found")
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Unassign project from member agents without deleting the agents.
		if recs, err := u.deps.Cells.ListAgents(r.Context(), cid); err == nil {
			for _, rec := range recs {
				if rec.Project != name {
					continue
				}
				rec.Project = ""
				var a config.Agent
				if yaml.Unmarshal([]byte(rec.AgentYAML), &a) == nil {
					a.Project = ""
					if y, merr := studio.MarshalAgent(a); merr == nil {
						rec.AgentYAML = y
					}
				}
				_, _ = u.deps.Cells.PutAgent(r.Context(), rec)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if _, _, ok := u.studioReady(w); !ok {
		return
	}
	if u.deps.Projects == nil {
		writeErr(w, http.StatusServiceUnavailable, "studio projects store is not wired on this instance")
		return
	}
	if err := u.deps.Projects.Delete(name); err != nil {
		if errors.Is(err, studio.ErrProjectNotFound) {
			writeErr(w, http.StatusNotFound, "project not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.notifyConfigMutated("studio", "project deleted "+name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
