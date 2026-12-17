package studio

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Only marked files are offered to Studio. Leave standalone user scenarios alone.
const ScenarioMarker = "# sandclave studio scenario v1\n"
const MaxScenarioBytes = 128 << 10
const maxScenarios = 16

type ScenarioFile struct {
	ID       string `json:"id"`
	YAML     string `json:"yaml"`
	Revision string `json:"revision"`
	Path     string `json:"path"`
}

func (w *Workspace) projectRoot() (*os.Root, error) {
	if w.ConfigDir != "" {
		return os.OpenRoot(w.ConfigDir)
	}
	if w.ConfigPath != "" {
		return os.OpenRoot(filepath.Dir(w.ConfigPath))
	}
	return nil, errors.New("scenario storage requires a local config")
}

func scenarioPath(agent, id string) string {
	if id == "starter" {
		return filepath.Join("scenarios", agent+".yaml")
	}
	return filepath.Join("scenarios", agent, id+".yaml")
}

func readScenario(root *os.Root, agent, id string) (ScenarioFile, error) {
	path := scenarioPath(agent, id)
	st, err := root.Lstat(path)
	if err != nil {
		return ScenarioFile{}, err
	}
	if !st.Mode().IsRegular() || st.Size() > MaxScenarioBytes {
		return ScenarioFile{}, ErrNotManaged
	}
	file, err := root.Open(path)
	if err != nil {
		return ScenarioFile{}, err
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, MaxScenarioBytes+1))
	if err != nil {
		return ScenarioFile{}, err
	}
	body, managed := strings.CutPrefix(string(b), ScenarioMarker)
	if !managed || len(b) > MaxScenarioBytes {
		return ScenarioFile{}, ErrNotManaged
	}
	return ScenarioFile{ID: id, YAML: body, Revision: fmt.Sprintf("%x", sha256.Sum256(b)), Path: filepath.ToSlash(path)}, nil
}

func scenarioFiles(root *os.Root, agent string) ([]ScenarioFile, error) {
	for _, dir := range []string{"scenarios", filepath.Join("scenarios", agent)} {
		st, err := root.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil || !st.IsDir() {
			return nil, ErrNotManaged
		}
	}
	ids := []string{"starter"}
	dir, err := root.Open(filepath.Join("scenarios", agent))
	if err == nil {
		defer dir.Close()
		entries, err := dir.ReadDir(257)
		if len(entries) > 256 {
			return nil, errors.New("too many entries in scenario directory")
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		for _, entry := range entries {
			if id, ok := strings.CutSuffix(entry.Name(), ".yaml"); ok && id != "starter" && studioNameRe.MatchString(id) {
				ids = append(ids, id)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	slices.Sort(ids[1:])
	files := []ScenarioFile{}
	for _, id := range ids {
		sc, err := readScenario(root, agent, id)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNotManaged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files = append(files, sc)
		if len(files) >= maxScenarios {
			break
		}
	}
	return files, nil
}

func (w *Workspace) Scenarios(agent string) ([]ScenarioFile, error) {
	if !studioNameRe.MatchString(agent) {
		return nil, errors.New("invalid agent name")
	}
	root, err := w.projectRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return scenarioFiles(root, agent)
}

// SaveScenario is serialized by the admin write lock. A new file cannot
// replace an existing scenario without the revision read by the editor.
func (w *Workspace) SaveScenario(agent, id, body, revision string) (ScenarioFile, error) {
	if !studioNameRe.MatchString(agent) || !studioNameRe.MatchString(id) {
		return ScenarioFile{}, errors.New("invalid agent or scenario name")
	}
	if len(body)+len(ScenarioMarker) > MaxScenarioBytes {
		return ScenarioFile{}, errors.New("scenario exceeds 128 KiB")
	}
	root, err := w.projectRoot()
	if err != nil {
		return ScenarioFile{}, err
	}
	defer root.Close()
	path := scenarioPath(agent, id)
	for _, d := range []string{"scenarios", filepath.Dir(path)} {
		if err := root.Mkdir(d, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return ScenarioFile{}, err
		}
		st, err := root.Lstat(d)
		if err != nil || !st.IsDir() {
			return ScenarioFile{}, errors.New("invalid scenario directory")
		}
	}
	current, err := readScenario(root, agent, id)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ScenarioFile{}, err
	}
	if current.Revision != revision {
		return ScenarioFile{}, ErrConflict
	}
	if revision == "" {
		files, err := scenarioFiles(root, agent)
		if err != nil {
			return ScenarioFile{}, err
		}
		if len(files) >= maxScenarios {
			return ScenarioFile{}, fmt.Errorf("at most %d scenarios per agent", maxScenarios)
		}
	}
	tmp := path + "." + rand.Text()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ScenarioFile{}, err
	}
	defer root.Remove(tmp)
	_, err = f.WriteString(ScenarioMarker + body)
	closeErr := f.Close()
	if err != nil {
		return ScenarioFile{}, err
	}
	if closeErr != nil {
		return ScenarioFile{}, closeErr
	}
	if revision == "" {
		err = root.Link(tmp, path)
	} else {
		err = root.Rename(tmp, path)
	}
	if err != nil {
		return ScenarioFile{}, err
	}
	return readScenario(root, agent, id)
}
