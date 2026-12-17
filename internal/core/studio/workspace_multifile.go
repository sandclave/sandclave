package studio

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/scriptpkg"
)

// ReadLoopPath inspects a loop reference (plugin:/package:/builtin: ref, single
// file, or multi-file directory) and returns its mode, entry file, file map, and
// primary source without failing on directory loops.
func ReadLoopPath(loopRef string) (mode, entry string, files map[string]string, singleSrc string, err error) {
	if loopRef == "" || strings.HasPrefix(loopRef, "plugin:") || strings.HasPrefix(loopRef, "package:") || strings.HasPrefix(loopRef, "builtin:") {
		return "ref", "", nil, "", nil
	}
	st, err := os.Stat(loopRef)
	if err != nil {
		return "", "", nil, "", err
	}
	if st.IsDir() {
		fmap, ent, _, rerr := scriptpkg.ReadLoopDir(loopRef)
		if rerr != nil {
			return "", "", nil, "", rerr
		}
		return "dir", ent, fmap, fmap[ent], nil
	}
	b, err := os.ReadFile(loopRef)
	if err != nil {
		return "", "", nil, "", err
	}
	src := string(b)
	base := filepath.Base(loopRef)
	return "file", base, map[string]string{base: src}, src, nil
}

func resourceStem(name string, spawn bool) string {
	if spawn {
		return "spawn-" + name
	}
	return name
}

func (w *Workspace) loopDirPath(name string, spawn bool) string {
	stem := resourceStem(name, spawn)
	if w.ConfigDir != "" {
		return filepath.Join(w.ConfigDir, "loops", stem)
	}
	return filepath.Join(w.Root, "loops", stem)
}

func (w *Workspace) loopFilePathFor(name string, spawn bool) string {
	return w.loopDirPath(name, spawn) + ".ts"
}

func (w *Workspace) promptPathFor(name string, spawn bool) string {
	stem := resourceStem(name, spawn)
	if w.ConfigDir != "" {
		return filepath.Join(w.ConfigDir, "prompts", stem+".md")
	}
	return filepath.Join(w.Root, "prompts", stem+".md")
}

func (w *Workspace) profilePathFor(name string, spawn bool) string {
	if w.ConfigDir == "" {
		return w.ConfigPath
	}
	profilesDir := filepath.Join(w.ConfigDir, "profiles")
	if files, err := filepath.Glob(filepath.Join(profilesDir, "*.yaml")); err == nil {
		sort.Strings(files)
		for _, f := range files {
			b, rerr := os.ReadFile(f)
			if rerr != nil {
				continue
			}
			var pf profileFile
			if yaml.Unmarshal(b, &pf) == nil && pf.Spawn == spawn && pf.Name == name {
				return f
			}
		}
	}
	base := name + ".yaml"
	if spawn {
		base = "spawn-" + name + ".yaml"
	}
	cand := filepath.Join(profilesDir, base)
	if _, err := os.Stat(cand); err == nil {
		prefix := "agent-"
		if spawn {
			prefix = "spawn-"
		}
		alt := filepath.Join(profilesDir, prefix+name+".yaml")
		for i := 2; fileExists(alt); i++ {
			alt = filepath.Join(profilesDir, fmt.Sprintf("%s%s-%d.yaml", prefix, name, i))
		}
		return alt
	}
	return cand
}

func (w *Workspace) managedFor(name string, spawn bool) bool {
	if w.Mode() != "configdir" {
		return true
	}
	b, err := os.ReadFile(w.profilePathFor(name, spawn))
	return err == nil && strings.HasPrefix(string(b), ManagedMarker)
}

// PersistedFor reports whether a static agent (spawn=false) or spawn profile (spawn=true)
// has a persisted definition on disk.
func (w *Workspace) PersistedFor(name string, spawn bool) bool {
	switch w.Mode() {
	case "configdir":
		return fileExists(w.profilePathFor(name, spawn))
	case "file":
		root, err := w.configRoot()
		if err != nil {
			return false
		}
		if !spawn {
			agents := config.MapValue(root, "agents")
			return agents != nil && config.MapValue(agents, name) != nil
		}
		profiles := config.MapValue(root, "profiles")
		if profiles == nil {
			return false
		}
		spawns := config.MapValue(profiles, "agent")
		return spawns != nil && config.MapValue(spawns, name) != nil
	}
	return false
}

// SourcePaths exposes the persisted source and both possible save targets.
func (w *Workspace) SourcePaths(name string, spawn bool) (source, file, dir string) {
	a, err := w.persistedProfile(name, spawn)
	if err != nil || a.Loop == "" {
		return
	}
	source = a.Loop
	if !filepath.IsAbs(source) {
		base := w.ConfigDir
		if base == "" {
			base = filepath.Dir(w.ConfigPath)
		}
		source = filepath.Join(base, source)
	}
	source, _ = filepath.Abs(source)
	file, _ = filepath.Abs(w.loopFilePathFor(name, spawn))
	dir, _ = filepath.Abs(w.loopDirPath(name, spawn))
	return
}

// Never delete a sibling tree when a single file and bundle coexist.
func (w *Workspace) ambiguousLoop(name string, spawn bool) bool {
	return fileExists(w.loopFilePathFor(name, spawn)) && dirExists(w.loopDirPath(name, spawn))
}

// FilesFor reports where the agent or spawn profile is (or would be) persisted.
func (w *Workspace) FilesFor(name string, spawn bool) AgentFiles {
	f := AgentFiles{
		Mode:             w.Mode(),
		LoopPath:         w.loopFilePathFor(name, spawn),
		InstructionsPath: w.promptPathFor(name, spawn),
		Spawn:            spawn,
	}
	if w.ConfigDir != "" {
		f.ProfilePath = w.profilePathFor(name, spawn)
	} else {
		f.ProfilePath = w.ConfigPath
	}
	if st, err := os.Stat(f.ProfilePath); err == nil {
		f.Mtime = st.ModTime().Unix()
	}
	f.Managed = w.managedFor(name, spawn)
	dirPath := w.loopDirPath(name, spawn)
	if st, err := os.Stat(dirPath); err == nil && st.IsDir() {
		f.LoopPath = dirPath
		f.LoopMode = "dir"
		if fmap, ent, _, rerr := scriptpkg.ReadLoopDir(dirPath); rerr == nil {
			f.LoopEntry = ent
			keys := make([]string, 0, len(fmap))
			for k := range fmap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			f.LoopFiles = keys
		}
	} else if fileExists(f.LoopPath) {
		f.LoopMode = "file"
	}
	return f
}

// StageFiles writes an agent or spawn profile's loop (single file or multi-file
// directory) and instructions to the workspace without modifying config.
func (w *Workspace) StageFiles(name string, spawn bool, loopSrc string, loopFiles map[string]string, loopEntry, instructionsSrc string) (loopPath, promptPath string, err error) {
	if !studioNameRe.MatchString(name) {
		return "", "", fmt.Errorf("agent name must be 1-64 chars of letters, digits, _ or -")
	}
	if len(loopFiles) == 0 && strings.TrimSpace(loopSrc) == "" {
		return "", "", fmt.Errorf("loop source is empty")
	}
	if w.Mode() == "" {
		return "", "", fmt.Errorf("this instance has no config file or config directory to persist into")
	}
	if w.ambiguousLoop(name, spawn) {
		return "", "", ErrConflict
	}
	promptPath = w.promptPathFor(name, spawn)
	if len(loopFiles) > 0 {
		loopPath = w.loopDirPath(name, spawn)
		if err := writeLoopBundleDir(loopPath, loopFiles, loopEntry); err != nil {
			return "", "", err
		}
		_ = os.Remove(w.loopFilePathFor(name, spawn))
	} else {
		loopPath = w.loopFilePathFor(name, spawn)
		if err := os.MkdirAll(filepath.Dir(loopPath), 0o755); err != nil {
			return "", "", err
		}
		if err := writeAtomic(loopPath, []byte(loopSrc)); err != nil {
			return "", "", err
		}
		_ = os.RemoveAll(w.loopDirPath(name, spawn))
	}
	if instructionsSrc != "" {
		if err := os.MkdirAll(filepath.Dir(promptPath), 0o755); err != nil {
			return "", "", err
		}
		if err := writeAtomic(promptPath, []byte(instructionsSrc)); err != nil {
			return "", "", err
		}
	} else if err := os.Remove(promptPath); err != nil && !os.IsNotExist(err) {
		return "", "", err
	}
	return loopPath, promptPath, nil
}

// StageTransientFiles writes an agent or spawn profile's loop (single file or
// multi-file directory) and instructions into a process-private temp directory.
func (w *Workspace) StageTransientFiles(name string, spawn bool, loopSrc string, loopFiles map[string]string, loopEntry, instructionsSrc string) (loopPath, promptPath string, err error) {
	if !studioNameRe.MatchString(name) {
		return "", "", fmt.Errorf("agent name must be 1-64 chars of letters, digits, _ or -")
	}
	if len(loopFiles) == 0 && strings.TrimSpace(loopSrc) == "" {
		return "", "", fmt.Errorf("loop source is empty")
	}
	stem := resourceStem(name, spawn)
	w.stageMu.Lock()
	if w.stageRoot == "" {
		dir, mkErr := os.MkdirTemp("", "sandclave-studio-stage-*")
		if mkErr != nil {
			w.stageMu.Unlock()
			return "", "", mkErr
		}
		w.stageRoot = dir
	}
	stageRoot := w.stageRoot
	w.stageMu.Unlock()
	promptPath = filepath.Join(stageRoot, "prompts", stem+".md")
	if len(loopFiles) > 0 {
		loopPath = filepath.Join(stageRoot, "loops", stem)
		if err := writeLoopBundleDir(loopPath, loopFiles, loopEntry); err != nil {
			return "", "", err
		}
		_ = os.Remove(filepath.Join(stageRoot, "loops", stem+".ts"))
	} else {
		loopPath = filepath.Join(stageRoot, "loops", stem+".ts")
		if err := os.MkdirAll(filepath.Dir(loopPath), 0o755); err != nil {
			return "", "", err
		}
		if err := writeAtomic(loopPath, []byte(loopSrc)); err != nil {
			return "", "", err
		}
		_ = os.RemoveAll(filepath.Join(stageRoot, "loops", stem))
	}
	if instructionsSrc != "" {
		if err := os.MkdirAll(filepath.Dir(promptPath), 0o755); err != nil {
			return "", "", err
		}
		if err := writeAtomic(promptPath, []byte(instructionsSrc)); err != nil {
			return "", "", err
		}
	} else if err := os.Remove(promptPath); err != nil && !os.IsNotExist(err) {
		return "", "", err
	}
	return loopPath, promptPath, nil
}

func writeLoopBundleDir(dir string, files map[string]string, entry string) error {
	norm := make(map[string]string, len(files))
	for rawPath, content := range files {
		p, err := scriptpkg.ValidateRelativeScriptPath(rawPath)
		if err != nil {
			return err
		}
		norm[p] = content
	}
	if entry != "" {
		normEntry, err := scriptpkg.ValidateRelativeScriptPath(entry)
		if err != nil {
			return err
		}
		if _, ok := norm[normEntry]; !ok {
			return fmt.Errorf("entry file %q not in loop_files", normEntry)
		}
		entry = normEntry
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// Remove stale files not in the new bundle.
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || p == dir {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		relOS, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}
		rel := filepath.ToSlash(relOS)
		if rel == "manifest.yaml" && entry != "" {
			return nil
		}
		if _, ok := norm[rel]; !ok {
			_ = os.Remove(p)
		}
		return nil
	})
	for rel, content := range norm {
		target := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := writeAtomic(target, []byte(content)); err != nil {
			return err
		}
	}
	manifestPath := filepath.Join(dir, "manifest.yaml")
	if entry != "" {
		b, err := yaml.Marshal(scriptpkg.LoopManifest{Entry: entry})
		if err != nil {
			return err
		}
		if err := writeAtomic(manifestPath, b); err != nil {
			return err
		}
	} else if err := os.Remove(manifestPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (w *Workspace) persistedProfile(name string, spawn bool) (a config.Agent, err error) {
	switch w.Mode() {
	case "configdir":
		b, rerr := os.ReadFile(w.profilePathFor(name, spawn))
		if rerr != nil {
			return a, rerr
		}
		var pf profileFile
		if derr := yaml.Unmarshal(b, &pf); derr != nil {
			return a, fmt.Errorf("parse %s: %w", w.profilePathFor(name, spawn), derr)
		}
		a = pf.Agent
	case "file":
		root, rerr := w.configRoot()
		if rerr != nil {
			return a, rerr
		}
		if !spawn {
			agents := config.MapValue(root, "agents")
			if agents == nil {
				return a, fmt.Errorf("no agents: section in %s", w.ConfigPath)
			}
			n := config.MapValue(agents, name)
			if n == nil {
				return a, fmt.Errorf("agent %q is not in %s", name, w.ConfigPath)
			}
			if derr := n.Decode(&a); derr != nil {
				return a, fmt.Errorf("parse agent %q: %w", name, derr)
			}
		} else {
			profiles := config.MapValue(root, "profiles")
			if profiles == nil {
				return a, fmt.Errorf("no profiles: section in %s", w.ConfigPath)
			}
			spawns := config.MapValue(profiles, "agent")
			if spawns == nil {
				return a, fmt.Errorf("no profiles.agent: section in %s", w.ConfigPath)
			}
			n := config.MapValue(spawns, name)
			if n == nil {
				return a, fmt.Errorf("spawn profile %q is not in %s", name, w.ConfigPath)
			}
			var sp config.SpawnProfile
			if derr := n.Decode(&sp); derr != nil {
				return a, fmt.Errorf("parse spawn profile %q: %w", name, derr)
			}
			a = SpawnProfileToAgent(sp)
		}
	default:
		return a, fmt.Errorf("this instance has no config file or config directory to persist into")
	}
	return a, nil
}

// LoadFor reads a persisted agent or spawn profile plus its loop (single or
// multi-file) and instructions sources.
func (w *Workspace) LoadFor(name string, spawn bool) (a config.Agent, loop string, loopFiles map[string]string, loopEntry, instructions string, f AgentFiles, err error) {
	f = w.FilesFor(name, spawn)
	a, err = w.persistedProfile(name, spawn)
	if err != nil {
		return
	}

	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		if w.ConfigDir != "" {
			return filepath.Join(w.ConfigDir, p)
		}
		if w.ConfigPath != "" {
			return filepath.Join(filepath.Dir(w.ConfigPath), p)
		}
		return p
	}
	if a.Loop != "" {
		mode, ent, fmap, single, lerr := ReadLoopPath(resolve(a.Loop))
		if lerr == nil {
			switch mode {
			case "dir":
				f.LoopMode = "dir"
				f.LoopEntry = ent
				loopEntry = ent
				loopFiles = fmap
				loop = single
				keys := make([]string, 0, len(fmap))
				for k := range fmap {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				f.LoopFiles = keys
			case "file":
				f.LoopMode = "file"
				loop = single
			}
		}
	}
	if a.Instructions.File != "" {
		if b, rerr := os.ReadFile(resolve(a.Instructions.File)); rerr == nil {
			instructions = string(b)
		}
	}
	f.Project = a.Project
	return a, loop, loopFiles, loopEntry, instructions, f, nil
}

// SaveWithFiles persists an agent or spawn profile (with single-file or
// multi-file loop) and validates the resulting config.
func (w *Workspace) SaveWithFiles(name string, spawn bool, a config.Agent, loopSrc string, loopFiles map[string]string, loopEntry, instructionsSrc string, expectMtime int64, force bool) (AgentFiles, error) {
	if !studioNameRe.MatchString(name) {
		return AgentFiles{}, fmt.Errorf("agent name must be 1-64 chars of letters, digits, _ or -")
	}
	f := w.FilesFor(name, spawn)
	if w.Mode() == "" {
		return f, fmt.Errorf("this instance has no config file or config directory to persist into")
	}
	if w.ambiguousLoop(name, spawn) {
		return f, ErrConflict
	}
	if expectMtime != 0 && f.Mtime != 0 && f.Mtime != expectMtime {
		return f, ErrConflict
	}
	if w.Mode() == "configdir" && !force && fileExists(f.ProfilePath) && !w.managedFor(name, spawn) {
		return f, ErrNotManaged
	}

	stem := resourceStem(name, spawn)
	isDir := len(loopFiles) > 0
	var diskLoopPath string
	if isDir {
		diskLoopPath = w.loopDirPath(name, spawn)
	} else {
		diskLoopPath = w.loopFilePathFor(name, spawn)
	}
	promptPath := w.promptPathFor(name, spawn)
	keepPromptRef := a.Instructions.Prompt != ""

	if w.Mode() == "configdir" {
		if isDir {
			a.Loop = filepath.ToSlash(filepath.Join("loops", stem))
		} else {
			a.Loop = filepath.ToSlash(filepath.Join("loops", stem+".ts"))
		}
		if !keepPromptRef {
			if instructionsSrc != "" {
				a.Instructions = config.InstructionsRef{File: filepath.ToSlash(filepath.Join("prompts", stem+".md"))}
			} else {
				a.Instructions = config.InstructionsRef{}
			}
		}
	} else {
		abs, err := filepath.Abs(diskLoopPath)
		if err != nil {
			return f, err
		}
		a.Loop = abs
		if rel, err := filepath.Rel(filepath.Dir(w.ConfigPath), abs); err == nil && filepath.Dir(rel) == "loops" {
			a.Loop = filepath.ToSlash(rel)
		}
		if !keepPromptRef {
			if instructionsSrc != "" {
				absP, err := filepath.Abs(promptPath)
				if err != nil {
					return f, err
				}
				a.Instructions = config.InstructionsRef{File: absP}
			} else {
				a.Instructions = config.InstructionsRef{}
			}
		}
	}

	var undo []undoStep
	rollback := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i].apply()
		}
	}

	if isDir {
		if err := writeLoopBundleDir(diskLoopPath, loopFiles, loopEntry); err != nil {
			return f, err
		}
		_ = w.removeTracked(w.loopFilePathFor(name, spawn), &undo)
	} else {
		if err := w.writeTracked(diskLoopPath, []byte(loopSrc), &undo); err != nil {
			return f, err
		}
		_ = os.RemoveAll(w.loopDirPath(name, spawn))
	}
	if !keepPromptRef {
		if instructionsSrc != "" {
			if err := w.writeTracked(promptPath, []byte(instructionsSrc), &undo); err != nil {
				rollback()
				return f, err
			}
		} else if err := w.removeTracked(promptPath, &undo); err != nil {
			rollback()
			return f, err
		}
	}

	switch w.Mode() {
	case "configdir":
		doc, err := buildProfileDocFor(name, spawn, a)
		if err != nil {
			rollback()
			return f, err
		}
		if err := w.writeTracked(f.ProfilePath, doc, &undo); err != nil {
			rollback()
			return f, err
		}
		if _, err := config.LoadDir(w.ConfigDir, w.Log); err != nil {
			rollback()
			return f, fmt.Errorf("persisted fragment does not load: %w", err)
		}
	case "file":
		doc, err := w.configRoot()
		if err != nil {
			rollback()
			return f, err
		}
		if !spawn {
			agents := config.MapValue(doc, "agents")
			if agents == nil {
				agents = &yaml.Node{Kind: yaml.MappingNode}
				config.SetMapKey(doc, "agents", agents)
			}
			node, err := agentNode(a)
			if err != nil {
				rollback()
				return f, err
			}
			config.SetMapKey(agents, name, node)
		} else {
			sp, err := AgentToSpawnProfile(name, a)
			if err != nil {
				rollback()
				return f, err
			}
			profiles := config.MapValue(doc, "profiles")
			if profiles == nil {
				profiles = &yaml.Node{Kind: yaml.MappingNode}
				config.SetMapKey(doc, "profiles", profiles)
			}
			spawns := config.MapValue(profiles, "agent")
			if spawns == nil {
				spawns = &yaml.Node{Kind: yaml.MappingNode}
				config.SetMapKey(profiles, "agent", spawns)
			}
			node, err := spawnProfileNode(sp)
			if err != nil {
				rollback()
				return f, err
			}
			config.SetMapKey(spawns, name, node)
		}
		b, err := w.marshalConfig(doc)
		if err != nil {
			rollback()
			return f, err
		}
		if err := config.ValidateAndSwap(w.ConfigPath, b); err != nil {
			rollback()
			return f, fmt.Errorf("persisted config does not load: %w", err)
		}
	}
	out := w.FilesFor(name, spawn)
	out.Project = a.Project
	return out, nil
}

// RemoveFor deletes a persisted static agent or spawn profile and its loop/prompt files.
func (w *Workspace) RemoveFor(name string, spawn bool, force bool) ([]string, error) {
	if !studioNameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid agent name")
	}
	f := w.FilesFor(name, spawn)
	if w.ambiguousLoop(name, spawn) {
		return nil, ErrConflict
	}
	var removed []string
	switch w.Mode() {
	case "configdir":
		if !fileExists(f.ProfilePath) {
			return nil, os.ErrNotExist
		}
		if !force && !w.managedFor(name, spawn) {
			return nil, ErrNotManaged
		}
		if err := os.Remove(f.ProfilePath); err != nil {
			return nil, err
		}
		removed = append(removed, f.ProfilePath)
	case "file":
		doc, err := w.configRoot()
		if err != nil {
			return nil, err
		}
		if !spawn {
			agents := config.MapValue(doc, "agents")
			if agents == nil || !config.DeleteMapKey(agents, name) {
				return nil, os.ErrNotExist
			}
		} else {
			profiles := config.MapValue(doc, "profiles")
			spawns := config.MapValue(profiles, "agent")
			if spawns == nil || !config.DeleteMapKey(spawns, name) {
				return nil, os.ErrNotExist
			}
		}
		b, err := w.marshalConfig(doc)
		if err != nil {
			return nil, err
		}
		if err := config.ValidateAndSwap(w.ConfigPath, b); err != nil {
			return nil, err
		}
		removed = append(removed, w.ConfigPath)
	default:
		return nil, fmt.Errorf("this instance has no config file or config directory to persist into")
	}
	if lp := w.loopFilePathFor(name, spawn); fileExists(lp) {
		if err := os.Remove(lp); err == nil {
			removed = append(removed, lp)
		}
	}
	if ld := w.loopDirPath(name, spawn); dirExists(ld) {
		if err := os.RemoveAll(ld); err == nil {
			removed = append(removed, ld)
		}
	}
	if pp := w.promptPathFor(name, spawn); fileExists(pp) {
		if err := os.Remove(pp); err == nil {
			removed = append(removed, pp)
		}
	}
	return removed, nil
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func buildProfileDocFor(name string, spawn bool, a config.Agent) ([]byte, error) {
	n, err := agentNode(a)
	if err != nil {
		return nil, err
	}
	spawnFlag := "false"
	if spawn {
		spawnFlag = "true"
	}
	root := &yaml.Node{Kind: yaml.MappingNode}
	root.Content = append(root.Content,
		scalar("name"), scalar(name),
		scalar("spawn"), scalar(spawnFlag))
	root.Content = append(root.Content, n.Content...)
	doc := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	b, err := config.MarshalDocument(doc)
	if err != nil {
		return nil, err
	}
	return append([]byte(ManagedMarker), b...), nil
}

// AgentToSpawnProfile converts a config.Agent form into a SpawnProfile, rejecting agent-only fields.
func AgentToSpawnProfile(name string, a config.Agent) (config.SpawnProfile, error) {
	if a.Persistent {
		return config.SpawnProfile{}, fmt.Errorf("spawn profile %q: persistent applies to static agents, not spawn profiles", name)
	}
	if a.Memory.IsInline {
		return config.SpawnProfile{}, fmt.Errorf("spawn profile %q: spawn profiles reference memory profiles by name, not inline stores", name)
	}
	return config.SpawnProfile{
		Project:       a.Project,
		Model:         a.Model,
		Loop:          a.Loop,
		Instructions:  a.Instructions,
		HistoryBudget: a.HistoryBudget,
		Memory:        a.Memory.Profile,
		Shell:         a.Shell,
		SSH:           a.SSH,
		Net:           a.Net,
		Safety:        a.Safety,
		Skills:        a.Skills,
		Capabilities:  a.Capabilities,
		CanContact:    a.CanContact,
		Credentials:   a.Credentials,
		InheritUser:   a.InheritUser,
		Extras:        a.Extras,
		Budget:        a.Budget,
	}, nil
}

// SpawnProfileToAgent converts a SpawnProfile into a config.Agent shape for Studio editing.
func SpawnProfileToAgent(sp config.SpawnProfile) config.Agent {
	return config.Agent{
		Project:       sp.Project,
		Loop:          sp.Loop,
		Model:         sp.Model,
		Instructions:  sp.Instructions,
		HistoryBudget: sp.HistoryBudget,
		Memory:        config.MemoryAgentConfig{Profile: sp.Memory},
		Safety:        sp.Safety,
		Shell:         sp.Shell,
		SSH:           sp.SSH,
		Net:           sp.Net,
		Skills:        sp.Skills,
		Capabilities:  sp.Capabilities,
		CanContact:    sp.CanContact,
		Credentials:   sp.Credentials,
		InheritUser:   sp.InheritUser,
		Extras:        sp.Extras,
		Budget:        sp.Budget,
	}
}

func spawnProfileNode(sp config.SpawnProfile) (*yaml.Node, error) {
	b, err := yaml.Marshal(sp)
	if err != nil {
		return nil, err
	}
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return nil, err
	}
	if len(n.Content) == 0 || n.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("spawn profile did not encode as a mapping")
	}
	root := n.Content[0]
	pruneMapping(root)
	switch {
	case sp.Instructions.File != "":
		config.SetMapKey(root, "instructions", scalar(sp.Instructions.File))
	case sp.Instructions.Prompt != "":
		m := &yaml.Node{Kind: yaml.MappingNode}
		config.SetMapKey(m, "prompt", scalar(sp.Instructions.Prompt))
		config.SetMapKey(root, "instructions", m)
	default:
		config.DeleteMapKey(root, "instructions")
	}
	return root, nil
}
