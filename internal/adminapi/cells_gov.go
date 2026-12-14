package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/safety"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/vm"
)

func (u *UI) cellPluginMap(ctx context.Context, cellID string) map[string]map[string]string {
	out := map[string]map[string]string{}
	if u.deps.Cells == nil {
		return out
	}
	files, err := u.deps.Cells.ListPluginFiles(ctx, cellID)
	if err != nil {
		return out
	}
	for _, f := range files {
		if out[f.Pkg] == nil {
			out[f.Pkg] = map[string]string{}
		}
		out[f.Pkg][f.FilePath] = f.Content
	}
	return out
}

func (u *UI) findPluginPackageUsers(ctx context.Context, cellID, pkgName string) []string {
	var usedBy []string
	importRe := "// af-import:"
	hasImport := func(src string) bool {
		for _, line := range strings.Split(src, "\n") {
			t := strings.TrimSpace(line)
			if rest, ok := strings.CutPrefix(t, importRe); ok && strings.TrimSpace(rest) == pkgName {
				return true
			}
		}
		return false
	}
	if ags, err := u.deps.Cells.ListAgents(ctx, cellID); err == nil {
		for _, ag := range ags {
			if hasImport(ag.LoopSrc) {
				usedBy = append(usedBy, "agent:"+ag.Name)
			}
		}
	}
	if pfs, err := u.deps.Cells.ListPluginFiles(ctx, cellID); err == nil {
		for _, pf := range pfs {
			if pf.Pkg == pkgName {
				continue
			}
			if hasImport(pf.Content) {
				usedBy = append(usedBy, "package:"+pf.Pkg+"/"+pf.FilePath)
			}
		}
	}
	return usedBy
}

func (u *UI) evictCellAgentsReferencing(ctx context.Context, cellID string) {
	if u.deps.Agents != nil {
		u.deps.Agents.EvictCell(cellID)
	}
}

func (u *UI) cellSafetyList(ctx context.Context, cellID string) (studio.SafetyList, error) {
	recs, err := u.deps.Cells.ListSafety(ctx, cellID)
	if err != nil {
		return studio.SafetyList{}, err
	}
	ags, _ := u.deps.Cells.ListAgents(ctx, cellID)
	usedByProfile := map[string][]string{}
	for _, ag := range ags {
		var a config.Agent
		_ = yaml.Unmarshal([]byte(ag.AgentYAML), &a)
		if a.Safety != "" {
			usedByProfile[a.Safety] = append(usedByProfile[a.Safety], ag.Name)
		}
	}

	profiles := []studio.SafetyProfileView{}
	classifiers := []studio.ClassifierView{}
	scriptFilters := []studio.ScriptFilterView{}
	usedByFilter := map[string][]string{}

	for _, rec := range recs {
		if rec.Kind == "profile" {
			var d studio.SafetyProfileDraft
			_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
			var cls, sfs []string
			for _, f := range d.Filters {
				if strings.HasPrefix(f, "classifier:") {
					n := strings.TrimPrefix(f, "classifier:")
					cls = append(cls, n)
					usedByFilter[f] = append(usedByFilter[f], rec.Name)
				} else if strings.HasPrefix(f, "script:") {
					n := strings.TrimPrefix(f, "script:")
					sfs = append(sfs, n)
					usedByFilter[f] = append(usedByFilter[f], rec.Name)
				}
			}
			profiles = append(profiles, studio.SafetyProfileView{
				Name:          rec.Name,
				Filters:       d.Filters,
				Agents:        usedByProfile[rec.Name],
				SpawnProfiles: []string{},
				Classifiers:   cls,
				ScriptFilters: sfs,
				Live:          true,
			})
		}
	}
	for _, rec := range recs {
		switch rec.Kind {
		case "classifier":
			var d studio.ClassifierDraft
			_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
			classifiers = append(classifiers, studio.ClassifierView{
				Name:           rec.Name,
				Model:          d.Model,
				Prompt:         d.Prompt,
				Mode:           d.Mode,
				Directions:     d.Directions,
				Sources:        d.Sources,
				Threshold:      d.Threshold,
				Categories:     d.Categories,
				Timeout:        d.Timeout,
				OnError:        d.OnError,
				OnSaturated:    d.OnSaturated,
				OnBudget:       d.OnBudget,
				MaxTokens:      d.MaxTokens,
				MaxInputChars:  d.MaxInputChars,
				MaxConcurrency: d.MaxConcurrency,
				Cache:          d.Cache,
				Budget:         d.Budget,
				Refusal:        d.Refusal,
				Fallback:       d.Fallback,
				UsedBy:         usedByFilter["classifier:"+rec.Name],
				Live:           true,
			})
		case "script_filter":
			var d studio.ScriptFilterDraft
			_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
			scriptFilters = append(scriptFilters, studio.ScriptFilterView{
				Name:        rec.Name,
				Source:      d.Source,
				Directions:  d.Directions,
				Sources:     d.Sources,
				Timeout:     d.Timeout,
				InstrBudget: d.InstrBudget,
				OnError:     d.OnError,
				Refusal:     d.Refusal,
				Fallback:    d.Fallback,
				UsedBy:      usedByFilter["script:"+rec.Name],
				Live:        true,
			})
		}
	}
	builtins := safety.FilterNames()
	sort.Strings(builtins)
	vcfg := u.buildCellValidationConfig(ctx, cellID)
	models := make([]string, 0, len(vcfg.Models))
	for name, m := range vcfg.Models {
		if m.UserKeyed() {
			continue
		}
		switch m.Provider {
		case "anthropic", "openai", "openai-responses", "gemini", "sandclave":
			models = append(models, name)
		}
	}
	sort.Strings(models)
	prompts := make([]string, 0, len(vcfg.Prompts))
	for name := range vcfg.Prompts {
		prompts = append(prompts, name)
	}
	sort.Strings(prompts)
	return studio.SafetyList{
		Mode:           "cell",
		Editable:       true,
		BuiltinFilters: builtins,
		Models:         models,
		Prompts:        prompts,
		Profiles:       profiles,
		Classifiers:    classifiers,
		ScriptFilters:  scriptFilters,
		Note:           "Saved in this virtual cell; active on new agent turns.",
	}, nil
}

func (u *UI) handleCellStudioSafety(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	list, err := u.cellSafetyList(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, safetyResponse{SafetyList: list, OK: true, RestartRequired: false})
}

func (u *UI) validateCellSafetyDraft(ctx context.Context, cellID string, req safetyValidateRequest) []string {
	var errs []string
	vcfg := u.buildCellValidationConfig(ctx, cellID)
	recs, _ := u.deps.Cells.ListSafety(ctx, cellID)
	existsByKind := func(kind, name string) bool {
		for _, rec := range recs {
			if rec.Kind == kind && rec.Name == name {
				return true
			}
		}
		return false
	}
	validSource := map[string]bool{
		"channel": true, "agent": true, "scheduler": true, "system": true,
	}
	switch req.Kind {
	case "profile":
		if req.Profile == nil || !cells.ValidResourceName(req.Profile.Name) {
			errs = append(errs, "invalid profile name")
		} else if req.Profile.Name == "default" || req.Profile.Name == "none" {
			errs = append(errs, fmt.Sprintf("safety profile name %q is reserved", req.Profile.Name))
		} else {
			if req.Creating && existsByKind("profile", req.Profile.Name) {
				errs = append(errs, fmt.Sprintf("safety profile %q already exists", req.Profile.Name))
			} else if !req.Creating && !existsByKind("profile", req.Profile.Name) {
				errs = append(errs, fmt.Sprintf("safety profile %q does not exist", req.Profile.Name))
			}
			knownClassifiers := map[string]bool{}
			knownScripts := map[string]bool{}
			for _, rec := range recs {
				if rec.Kind == "classifier" {
					knownClassifiers[rec.Name] = true
				} else if rec.Kind == "script_filter" {
					knownScripts[rec.Name] = true
				}
			}
			seen := map[string]bool{}
			for _, f := range req.Profile.Filters {
				f = strings.TrimSpace(f)
				if f == "" {
					continue
				}
				if seen[f] {
					errs = append(errs, fmt.Sprintf("filter %q appears more than once", f))
					continue
				}
				seen[f] = true
				if cname, ok := strings.CutPrefix(f, "classifier:"); ok {
					if !knownClassifiers[cname] {
						errs = append(errs, fmt.Sprintf("safety profile %q references unknown classifier %q", req.Profile.Name, cname))
					}
					continue
				}
				if sname, ok := strings.CutPrefix(f, "script:"); ok {
					if !knownScripts[sname] {
						errs = append(errs, fmt.Sprintf("safety profile %q references unknown script filter %q", req.Profile.Name, sname))
					}
					continue
				}
				if _, ok := safety.Builtin(f); !ok {
					errs = append(errs, fmt.Sprintf("safety profile %q references unknown filter %q", req.Profile.Name, f))
				}
			}
		}
	case "classifier":
		if req.Classifier == nil || !cells.ValidResourceName(req.Classifier.Name) {
			errs = append(errs, "invalid classifier name")
		} else {
			c := req.Classifier
			if req.Creating && existsByKind("classifier", c.Name) {
				errs = append(errs, fmt.Sprintf("classifier %q already exists", c.Name))
			} else if !req.Creating && !existsByKind("classifier", c.Name) {
				errs = append(errs, fmt.Sprintf("classifier %q does not exist", c.Name))
			}
			if strings.TrimSpace(c.Model) == "" {
				errs = append(errs, "classifier model is required")
			} else if m, ok := vcfg.Models[c.Model]; !ok {
				errs = append(errs, fmt.Sprintf("classifier %q references unknown model %q", c.Name, c.Model))
			} else if m.UserKeyed() {
				errs = append(errs, fmt.Sprintf("classifier %q model %q uses key_source: user; classifiers must use an engine-owned key", c.Name, c.Model))
			} else if m.Provider == "rerank" {
				errs = append(errs, fmt.Sprintf("classifier %q model %q uses provider %q, which cannot answer a classification call", c.Name, c.Model, m.Provider))
			}
			if c.Prompt != "" {
				if _, ok := vcfg.Prompts[c.Prompt]; !ok {
					errs = append(errs, fmt.Sprintf("classifier %q references unknown prompt %q", c.Name, c.Prompt))
				}
			}
			switch c.Mode {
			case "", "enforce", "shadow":
			default:
				errs = append(errs, fmt.Sprintf("mode %q is not enforce or shadow", c.Mode))
			}
			for _, d := range c.Directions {
				if d != "ingress" && d != "egress" {
					errs = append(errs, fmt.Sprintf("direction %q is not ingress or egress", d))
				}
			}
			for _, s := range c.Sources {
				if !validSource[s] {
					errs = append(errs, fmt.Sprintf("source %q is not channel, agent, scheduler, or system", s))
				}
			}
			if c.Threshold != nil && (*c.Threshold < 0 || *c.Threshold > 1) {
				errs = append(errs, "threshold must be between 0 and 1")
			}
			if c.Timeout != "" {
				if d, err := time.ParseDuration(c.Timeout); err != nil || d <= 0 {
					errs = append(errs, fmt.Sprintf("timeout %q must be a positive duration", c.Timeout))
				}
			}
			if c.Cache.TTL != "" {
				if d, err := time.ParseDuration(c.Cache.TTL); err != nil || d <= 0 {
					errs = append(errs, fmt.Sprintf("cache.ttl %q must be a positive duration", c.Cache.TTL))
				}
			}
			for _, field := range []struct {
				name  string
				value string
			}{
				{"on_error", c.OnError},
				{"on_saturated", c.OnSaturated},
				{"on_budget_exhausted", c.OnBudget},
			} {
				switch field.value {
				case "", "block", "pass":
				default:
					errs = append(errs, fmt.Sprintf("%s %q is not block or pass", field.name, field.value))
				}
			}
			if len(c.Categories) == 0 {
				errs = append(errs, "categories must name at least one label")
			} else {
				allow := false
				for label, rawAction := range c.Categories {
					action, target := safety.ParseCategoryAction(rawAction)
					switch action {
					case "allow":
						allow = true
					case "review", "block":
					case "redirect":
						if _, ok := vcfg.Models[target]; !ok {
							errs = append(errs, fmt.Sprintf("category %q redirect targets unknown model %q", label, target))
						}
					default:
						errs = append(errs, fmt.Sprintf("category %q action %q is not allow, review, block, or redirect:<model>", label, rawAction))
					}
				}
				if !allow {
					errs = append(errs, "categories need at least one allow label (e.g. safe: allow)")
				}
			}
			if c.Budget.TokensPerDay < 0 || c.MaxTokens < 0 || c.MaxInputChars < 0 || c.MaxConcurrency < 0 || c.Cache.Size < 0 {
				errs = append(errs, "numeric limits (max_tokens, max_input_chars, max_concurrency, cache.size, tokens_per_day) must be >= 0")
			}
		}
	case "script_filter":
		if req.ScriptFilter == nil || !cells.ValidResourceName(req.ScriptFilter.Name) {
			errs = append(errs, "invalid script_filter name")
		} else {
			sf := req.ScriptFilter
			if req.Creating && existsByKind("script_filter", sf.Name) {
				errs = append(errs, fmt.Sprintf("script safety filter %q already exists", sf.Name))
			} else if !req.Creating && !existsByKind("script_filter", sf.Name) {
				errs = append(errs, fmt.Sprintf("script safety filter %q does not exist", sf.Name))
			}
			if sf.File != "" {
				errs = append(errs, "filesystem safety script paths are not allowed in virtual cell mode")
			} else if strings.TrimSpace(sf.Source) == "" {
				errs = append(errs, "script_filter source is required")
			} else if err := safety.ValidateScriptSource(sf.Source); err != nil {
				errs = append(errs, err.Error())
			} else if err := vm.CompileCheck("safety-"+sf.Name+".ts", sf.Source); err != nil {
				errs = append(errs, err.Error())
			}
			for _, d := range sf.Directions {
				if d != "ingress" && d != "egress" {
					errs = append(errs, fmt.Sprintf("direction %q is not ingress or egress", d))
				}
			}
			for _, s := range sf.Sources {
				if !validSource[s] {
					errs = append(errs, fmt.Sprintf("source %q is not channel, agent, scheduler, or system", s))
				}
			}
			if sf.Timeout != "" {
				d, err := time.ParseDuration(sf.Timeout)
				if err != nil || d <= 0 {
					errs = append(errs, fmt.Sprintf("timeout %q must be a positive duration", sf.Timeout))
				} else if d > 10*time.Second {
					errs = append(errs, fmt.Sprintf("timeout %q must be at most 10s", sf.Timeout))
				}
			}
			if sf.InstrBudget < 0 {
				errs = append(errs, "instr_budget must not be negative")
			}
			switch sf.OnError {
			case "", "pass", "block":
			default:
				errs = append(errs, fmt.Sprintf("on_error %q is not pass or block", sf.OnError))
			}
		}
	default:
		errs = append(errs, "kind must be profile, classifier, or script_filter")
	}
	return errs
}

func (u *UI) handleCellStudioSafetyValidate(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req safetyValidateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	errs := u.validateCellSafetyDraft(r.Context(), cellID, req)
	writeJSON(w, http.StatusOK, map[string]any{"ok": len(errs) == 0, "errors": errs})
}

func (u *UI) saveCellSafetyProfile(w http.ResponseWriter, r *http.Request, cellID string, creating bool) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		Profile studio.SafetyProfileDraft `json:"profile"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !creating {
		req.Profile.Name = r.PathValue("name")
	}
	if errs := u.validateCellSafetyDraft(r.Context(), cellID, safetyValidateRequest{Kind: "profile", Creating: creating, Profile: &req.Profile}); len(errs) > 0 {
		writeErr(w, http.StatusBadRequest, strings.Join(errs, "; "))
		return
	}
	raw, _ := cells.MarshalJSONConfig(req.Profile)
	if _, err := u.deps.Cells.PutSafety(r.Context(), cells.SafetyRecord{CellID: cellID, Kind: "profile", Name: req.Profile.Name, ConfigJSON: raw}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellSafetyList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, safetyResponse{SafetyList: list, OK: true, RestartRequired: false, SavedNote: "saved and active for this virtual cell"})
}

func (u *UI) deleteCellSafetyKind(w http.ResponseWriter, r *http.Request, cellID, kind string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	name := r.PathValue("name")
	switch kind {
	case "profile":
		if ags, err := u.deps.Cells.ListAgents(r.Context(), cellID); err == nil {
			for _, ag := range ags {
				var a config.Agent
				_ = yaml.Unmarshal([]byte(ag.AgentYAML), &a)
				if a.Safety == name {
					writeErr(w, http.StatusConflict, fmt.Sprintf("safety profile %q is still used by agent %q", name, ag.Name))
					return
				}
			}
		}
	case "classifier", "script_filter":
		ref := kind + ":" + name
		if kind == "script_filter" {
			ref = "script:" + name
		}
		if recs, err := u.deps.Cells.ListSafety(r.Context(), cellID); err == nil {
			for _, rec := range recs {
				if rec.Kind != "profile" {
					continue
				}
				var p studio.SafetyProfileDraft
				_ = cells.DecodeJSONConfig(rec.ConfigJSON, &p)
				for _, f := range p.Filters {
					if f == ref {
						writeErr(w, http.StatusConflict, fmt.Sprintf("%s %q is still referenced by safety profile %q", kind, name, rec.Name))
						return
					}
				}
			}
		}
	}
	if err := u.deps.Cells.DeleteSafety(r.Context(), cellID, kind, name); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellSafetyList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, safetyResponse{SafetyList: list, OK: true, RestartRequired: false, SavedNote: "deleted"})
}

func (u *UI) saveCellSafetyClassifier(w http.ResponseWriter, r *http.Request, cellID string, creating bool) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		Classifier studio.ClassifierDraft `json:"classifier"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !creating {
		req.Classifier.Name = r.PathValue("name")
	}
	if errs := u.validateCellSafetyDraft(r.Context(), cellID, safetyValidateRequest{Kind: "classifier", Creating: creating, Classifier: &req.Classifier}); len(errs) > 0 {
		writeErr(w, http.StatusBadRequest, strings.Join(errs, "; "))
		return
	}
	raw, _ := cells.MarshalJSONConfig(req.Classifier)
	if _, err := u.deps.Cells.PutSafety(r.Context(), cells.SafetyRecord{CellID: cellID, Kind: "classifier", Name: req.Classifier.Name, ConfigJSON: raw}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellSafetyList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, safetyResponse{SafetyList: list, OK: true, RestartRequired: false, SavedNote: "saved and active for this virtual cell"})
}

func (u *UI) saveCellSafetyScriptFilter(w http.ResponseWriter, r *http.Request, cellID string, creating bool) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		ScriptFilter studio.ScriptFilterDraft `json:"script_filter"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !creating {
		req.ScriptFilter.Name = r.PathValue("name")
	}
	if errs := u.validateCellSafetyDraft(r.Context(), cellID, safetyValidateRequest{Kind: "script_filter", Creating: creating, ScriptFilter: &req.ScriptFilter}); len(errs) > 0 {
		writeErr(w, http.StatusBadRequest, strings.Join(errs, "; "))
		return
	}
	raw, _ := cells.MarshalJSONConfig(req.ScriptFilter)
	if _, err := u.deps.Cells.PutSafety(r.Context(), cells.SafetyRecord{CellID: cellID, Kind: "script_filter", Name: req.ScriptFilter.Name, ConfigJSON: raw}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellSafetyList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, safetyResponse{SafetyList: list, OK: true, RestartRequired: false, SavedNote: "saved and active for this virtual cell"})
}

// ---- Memory Profiles (cell mode; platform main_db backend only) ------------

func (u *UI) cellMemoryList(ctx context.Context, cellID string) (studio.MemoryList, error) {
	recs, err := u.deps.Cells.ListMemoryProfiles(ctx, cellID)
	if err != nil {
		return studio.MemoryList{}, err
	}
	ags, _ := u.deps.Cells.ListAgents(ctx, cellID)
	usedBy := map[string][]string{}
	for _, ag := range ags {
		var a config.Agent
		_ = yaml.Unmarshal([]byte(ag.AgentYAML), &a)
		if a.Memory.Profile != "" {
			usedBy[a.Memory.Profile] = append(usedBy[a.Memory.Profile], ag.Name)
		}
	}
	profiles := make([]studio.MemoryProfileView, 0, len(recs))
	profileNames := []string{}
	for _, rec := range recs {
		var d studio.MemoryProfileDraft
		_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
		d.Name = rec.Name
		profileNames = append(profileNames, rec.Name)
		profiles = append(profiles, studio.MemoryProfileView{
			MemoryProfileDraft: d,
			Agents:             usedBy[rec.Name],
			SpawnProfiles:      []string{},
			Live:               true,
		})
	}
	ms, _ := u.deps.Cells.ListModels(ctx, cellID)
	models := []string{}
	rerankModels := []string{}
	for _, sm := range u.deps.CellsCfg.SharedModels {
		if u.deps.Models != nil {
			if m, err := u.deps.Models.Get(sm); err == nil {
				if m.Provider == "rerank" {
					rerankModels = append(rerankModels, sm)
					continue
				}
				if config.IsDecisionProvider(m.Provider) {
					continue
				}
			}
		}
		models = append(models, sm)
	}
	for _, m := range ms {
		var mc config.Model
		_ = cells.DecodeJSONConfig(m.ConfigJSON, &mc)
		if mc.Provider == "rerank" {
			rerankModels = append(rerankModels, m.Name)
		} else if !config.IsDecisionProvider(mc.Provider) {
			models = append(models, m.Name)
		}
	}
	return studio.MemoryList{
		Mode:      "cell",
		Editable:  true,
		Providers: []string{"postgres"},
		Backends: []studio.MemoryBackendView{{
			Name:      "main_db",
			Provider:  "platform",
			Profiles:  profileNames,
			OtherKeys: []string{},
			Implicit:  true,
			Live:      true,
		}},
		Profiles:      profiles,
		BuiltinAgents: []string{},
		Models:        models,
		RerankModels:  rerankModels,
		WritePlugins:  []string{"plugin:routing_table"},
		RecallPlugins: []string{"plugin:recency", "plugin:semantic"},
		Requires:      []string{"kv", "text_search", "vector"},
		Note:          "Memory profiles run on the platform main_db backend with strict cell isolation.",
	}, nil
}

func (u *UI) handleCellStudioMemory(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	list, err := u.cellMemoryList(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, memoryResponse{MemoryList: list, OK: true, RestartRequired: false})
}

func (u *UI) validateCellMemoryProfile(ctx context.Context, cellID string, d studio.MemoryProfileDraft) []string {
	var errs []string
	if !cells.ValidResourceName(d.Name) {
		errs = append(errs, "invalid profile name")
	} else if d.Name == "conversational" {
		errs = append(errs, "memory profile name \"conversational\" is reserved")
	}
	if len(d.Stores) == 0 {
		errs = append(errs, "memory profile needs at least one store")
	}
	for _, s := range d.Stores {
		if s.Backend != "" && s.Backend != "main_db" {
			errs = append(errs, fmt.Sprintf("store %q must use backend main_db in virtual cell mode", s.Name))
		}
		if s.Pool != "" {
			errs = append(errs, fmt.Sprintf("store %q cannot reference shared platform pool %q", s.Name, s.Pool))
		}
	}
	vcfg := u.buildCellValidationConfig(ctx, cellID)
	if d.EmbedModel != "" {
		if _, ok := vcfg.Models[d.EmbedModel]; !ok {
			errs = append(errs, fmt.Sprintf("memory profile %q references unknown embed_model %q", d.Name, d.EmbedModel))
		}
	}
	if d.RerankModel != "" {
		m, ok := vcfg.Models[d.RerankModel]
		if !ok {
			errs = append(errs, fmt.Sprintf("memory profile %q references unknown rerank_model %q", d.Name, d.RerankModel))
		} else if m.Provider != "rerank" {
			errs = append(errs, fmt.Sprintf("memory profile %q rerank_model %q uses provider %q (want rerank)", d.Name, d.RerankModel, m.Provider))
		}
	}
	return errs
}

func (u *UI) handleCellStudioMemoryValidate(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req memoryValidateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Kind != "profile" || req.Profile == nil {
		writeErr(w, http.StatusForbidden, "memory backends are managed by the platform")
		return
	}
	errs := u.validateCellMemoryProfile(r.Context(), cellID, *req.Profile)
	writeJSON(w, http.StatusOK, map[string]any{"ok": len(errs) == 0, "errors": errs})
}

func (u *UI) saveCellMemoryProfile(w http.ResponseWriter, r *http.Request, cellID string, creating bool) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		Profile studio.MemoryProfileDraft `json:"profile"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !creating {
		req.Profile.Name = r.PathValue("name")
	}
	if errs := u.validateCellMemoryProfile(r.Context(), cellID, req.Profile); len(errs) > 0 {
		writeErr(w, http.StatusBadRequest, strings.Join(errs, "; "))
		return
	}
	for i := range req.Profile.Stores {
		if req.Profile.Stores[i].Backend == "" {
			req.Profile.Stores[i].Backend = "main_db"
		}
	}
	raw, _ := cells.MarshalJSONConfig(req.Profile)
	if _, err := u.deps.Cells.PutMemoryProfile(r.Context(), cells.MemoryProfileRecord{CellID: cellID, Name: req.Profile.Name, ConfigJSON: raw}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellMemoryList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, memoryResponse{MemoryList: list, OK: true, RestartRequired: false, SavedNote: "saved and active for new agent turns"})
}

func (u *UI) deleteCellMemoryProfile(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	name := r.PathValue("name")
	if ags, err := u.deps.Cells.ListAgents(r.Context(), cellID); err == nil {
		for _, ag := range ags {
			var a config.Agent
			_ = yaml.Unmarshal([]byte(ag.AgentYAML), &a)
			if a.Memory.Profile == name {
				writeErr(w, http.StatusConflict, fmt.Sprintf("memory profile %q is still used by agent %q", name, ag.Name))
				return
			}
		}
	}
	if err := u.deps.Cells.DeleteMemoryProfile(r.Context(), cellID, name); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellMemoryList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, memoryResponse{MemoryList: list, OK: true, RestartRequired: false, SavedNote: "deleted"})
}

// ---- Plugins (cell mode; custom packages stored in DB) ---------------------

func (u *UI) cellPluginsList(ctx context.Context, cellID string) (studio.PluginsList, error) {
	files, err := u.deps.Cells.ListPluginFiles(ctx, cellID)
	if err != nil {
		return studio.PluginsList{}, err
	}
	byPkg := map[string][]studio.PackageFileView{}
	for _, f := range files {
		byPkg[f.Pkg] = append(byPkg[f.Pkg], studio.PackageFileView{
			Name:   f.FilePath,
			Path:   "cell://" + cellID + "/plugins/" + f.Pkg + "/" + f.FilePath,
			MTime:  f.UpdatedAt,
			Source: f.Content,
		})
	}
	names := make([]string, 0, len(byPkg))
	for n := range byPkg {
		names = append(names, n)
	}
	sort.Strings(names)
	pkgs := make([]studio.PackageView, 0, len(names))
	for _, n := range names {
		pkgs = append(pkgs, studio.PackageView{
			Name:    n,
			Dir:     "cell://" + cellID + "/plugins/" + n,
			Managed: true,
			Files:   byPkg[n],
		})
	}
	return studio.PluginsList{
		Mode:           "cell",
		Editable:       true,
		PreludeVersion: vm.PreludeVersion,
		Builtins:       []studio.BuiltinPluginView{},
		Packages:       pkgs,
		Note:           "Custom TypeScript plugin packages stored in your virtual cell.",
	}, nil
}

func (u *UI) handleCellStudioPlugins(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	list, err := u.cellPluginsList(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pluginsResponse{PluginsList: list, OK: true})
}

func (u *UI) handleCellStudioPluginValidate(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req pluginValidateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var errs []string
	if strings.TrimSpace(req.Source) == "" {
		errs = append(errs, "source is empty")
	} else {
		pkgMap := u.cellPluginMap(r.Context(), cellID)
		if req.Kind == "package" {
			file := strings.TrimSpace(req.File)
			if file == "" {
				file = "index.ts"
			}
			if err := scriptpkg.CheckVirtualPackageFile(req.Name, file, req.Source, pkgMap); err != nil {
				errs = append(errs, err.Error())
			}
		} else if err := scriptpkg.CheckVirtualSource(req.Name+".ts", req.Source, pkgMap); err != nil {
			errs = append(errs, err.Error())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": len(errs) == 0, "errors": errs})
}

const (
	cellMaxPluginPackages   = 32
	cellMaxPluginFiles      = 128
	cellMaxPluginFileBytes  = 256 << 10
	cellMaxPluginTotalBytes = 2 << 20
)

func normalizeCellPluginFile(raw string) (string, error) {
	norm, err := scriptpkg.ValidateRelativeScriptPath(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if strings.Contains(norm, "/") {
		return "", fmt.Errorf("plugin file must be a flat .ts or .js filename")
	}
	return norm, nil
}

func (u *UI) checkCellPluginQuota(ctx context.Context, cellID, pkgName, fileName string, newBytes int) error {
	if newBytes > cellMaxPluginFileBytes {
		return fmt.Errorf("plugin file exceeds max size (%d bytes)", cellMaxPluginFileBytes)
	}
	existing, err := u.deps.Cells.ListPluginFiles(ctx, cellID)
	if err != nil {
		return err
	}
	pkgs := map[string]struct{}{pkgName: {}}
	fileCount := 0
	var totalBytes int64
	seenTarget := false
	for _, f := range existing {
		pkgs[f.Pkg] = struct{}{}
		if f.Pkg == pkgName && f.FilePath == fileName {
			seenTarget = true
			totalBytes += int64(newBytes)
		} else {
			totalBytes += int64(len(f.Content))
		}
		fileCount++
	}
	if !seenTarget {
		fileCount++
		totalBytes += int64(newBytes)
	}
	if len(pkgs) > cellMaxPluginPackages {
		return fmt.Errorf("cell plugin package limit reached (%d)", cellMaxPluginPackages)
	}
	if fileCount > cellMaxPluginFiles {
		return fmt.Errorf("cell plugin file limit reached (%d)", cellMaxPluginFiles)
	}
	maxTotal := int64(cellMaxPluginTotalBytes)
	if cell, cerr := u.deps.Cells.GetCell(ctx, cellID); cerr == nil {
		if capBytes := u.effectiveCellStorageCap(cell); capBytes > 0 && capBytes < maxTotal {
			maxTotal = capBytes
		}
	}
	if totalBytes > maxTotal {
		return fmt.Errorf("cell plugin total size exceeds limit (%d bytes)", maxTotal)
	}
	return nil
}

func (u *UI) handleCellPluginPackageCreate(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		Name   string `json:"name"`
		File   string `json:"file"`
		Source string `json:"source"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !cells.ValidResourceName(req.Name) {
		writeErr(w, http.StatusBadRequest, "invalid package name")
		return
	}
	file := strings.TrimSpace(req.File)
	if file == "" {
		file = "init.ts"
	}
	normFile, err := normalizeCellPluginFile(file)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := req.Source
	if strings.TrimSpace(src) == "" {
		src = "// af-prelude-version: 2\nexport {}\n"
	} else if err := scriptpkg.CheckVirtualPackageFile(req.Name, normFile, src, u.cellPluginMap(r.Context(), cellID)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := u.checkCellPluginQuota(r.Context(), cellID, req.Name, normFile, len(src)); err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if _, err := u.deps.Cells.PutPluginFile(r.Context(), cells.PluginFileRecord{
		CellID: cellID, Pkg: req.Name, FilePath: normFile, Content: src,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellPluginsList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, pluginsResponse{PluginsList: list, OK: true})
}

func (u *UI) handleCellPluginPackageDelete(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	pkgName := r.PathValue("name")
	if !cells.ValidResourceName(pkgName) {
		writeErr(w, http.StatusBadRequest, "invalid package name")
		return
	}
	if usedBy := u.findPluginPackageUsers(r.Context(), cellID, pkgName); len(usedBy) > 0 {
		writeErr(w, http.StatusConflict, fmt.Sprintf("package %q is still imported by %s", pkgName, strings.Join(usedBy, ", ")))
		return
	}
	if err := u.deps.Cells.DeletePluginPackage(r.Context(), cellID, pkgName); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "package not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellPluginsList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, pluginsResponse{PluginsList: list, OK: true})
}

func (u *UI) handleCellPluginFilePut(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req pluginSourceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	pkgName := r.PathValue("name")
	if !cells.ValidResourceName(pkgName) {
		writeErr(w, http.StatusBadRequest, "invalid package name")
		return
	}
	normFile, err := normalizeCellPluginFile(r.PathValue("file"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := scriptpkg.CheckVirtualPackageFile(pkgName, normFile, req.Source, u.cellPluginMap(r.Context(), cellID)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := u.checkCellPluginQuota(r.Context(), cellID, pkgName, normFile, len(req.Source)); err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if _, err := u.deps.Cells.PutPluginFile(r.Context(), cells.PluginFileRecord{
		CellID: cellID, Pkg: pkgName, FilePath: normFile, Content: req.Source,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellPluginsList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, pluginsResponse{PluginsList: list, OK: true})
}

func (u *UI) handleCellPluginFileDelete(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	pkgName := r.PathValue("name")
	if !cells.ValidResourceName(pkgName) {
		writeErr(w, http.StatusBadRequest, "invalid package name")
		return
	}
	normFile, err := normalizeCellPluginFile(r.PathValue("file"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pkgMap := u.cellPluginMap(r.Context(), cellID)
	if len(pkgMap[pkgName]) <= 1 {
		if usedBy := u.findPluginPackageUsers(r.Context(), cellID, pkgName); len(usedBy) > 0 {
			writeErr(w, http.StatusConflict, fmt.Sprintf("cannot delete last script file in package %q while imported by %s", pkgName, strings.Join(usedBy, ", ")))
			return
		}
	}
	if err := u.deps.Cells.DeletePluginFile(r.Context(), cellID, pkgName, normFile); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "file not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.evictCellAgentsReferencing(r.Context(), cellID)
	list, _ := u.cellPluginsList(r.Context(), cellID)
	writeJSON(w, http.StatusOK, pluginsResponse{PluginsList: list, OK: true})
}
