package studio

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ErrProjectNotFound is returned when a named Studio project does not exist.
var ErrProjectNotFound = errors.New("project not found")

// Project groups related static agents, spawn profiles, multi-file loops, and shared packages.
type Project struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Packages    []string `yaml:"packages,omitempty" json:"packages,omitempty"`
	Prompts     []string `yaml:"prompts,omitempty" json:"prompts,omitempty"`
	UpdatedAt   int64    `yaml:"updated_at,omitempty" json:"updated_at,omitempty"`
}

type projectsFile struct {
	Projects []Project `yaml:"projects"`
}

// ProjectStore persists named Studio projects in a projects.yaml file.
type ProjectStore struct {
	mu   sync.Mutex
	path string
}

// NewProjectStore constructs a ProjectStore backed by path (typically <configDir>/projects.yaml).
func NewProjectStore(path string) *ProjectStore {
	return &ProjectStore{path: path}
}

func (s *ProjectStore) loadLocked() ([]Project, error) {
	if s == nil || s.path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var pf projectsFile
	if err := yaml.Unmarshal(b, &pf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.path, err)
	}
	return pf.Projects, nil
}

func (s *ProjectStore) saveLocked(list []Project) error {
	if s == nil || s.path == "" {
		return fmt.Errorf("project store path not configured")
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	b, err := yaml.Marshal(projectsFile{Projects: list})
	if err != nil {
		return err
	}
	return writeAtomic(s.path, b)
}

// List returns all projects sorted by name.
func (s *ProjectStore) List() ([]Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.loadLocked()
	if err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

// Get returns a single project by name.
func (s *ProjectStore) Get(name string) (Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.loadLocked()
	if err != nil {
		return Project{}, err
	}
	for _, p := range list {
		if p.Name == name {
			return p, nil
		}
	}
	return Project{}, ErrProjectNotFound
}

// Put creates or updates a project.
func (s *ProjectStore) Put(p Project) (Project, error) {
	if !studioNameRe.MatchString(p.Name) {
		return Project{}, fmt.Errorf("project name must be 1-64 chars of letters, digits, _ or -")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.loadLocked()
	if err != nil {
		return Project{}, err
	}
	p.UpdatedAt = time.Now().Unix()
	replaced := false
	for i := range list {
		if list[i].Name == p.Name {
			list[i] = p
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	if err := s.saveLocked(list); err != nil {
		return Project{}, err
	}
	return p, nil
}

// Delete removes a project by name.
func (s *ProjectStore) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.loadLocked()
	if err != nil {
		return err
	}
	idx := -1
	for i := range list {
		if list[i].Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrProjectNotFound
	}
	list = append(list[:idx], list[idx+1:]...)
	return s.saveLocked(list)
}
