package shelljobs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
)

// PackagesRequest describes a declarative package-management operation against
// a project's .sandclave/shell.yaml manifest.
type PackagesRequest struct {
	Scope          string
	Owner          string
	Agent          string
	UserUUID       string
	MembershipUUID string
	Profile        Profile
	Project        string
	Action         string // list | add | remove | set | clear
	Packages       []string
	Verify         bool
	TranslateApt   bool
}

// PackagesResult summarizes the project's updated declarative packages and any
// apt->nixpkgs translation hints.
type PackagesResult struct {
	OK                  bool                `json:"ok"`
	Action              string              `json:"action"`
	Project             string              `json:"project"`
	ManifestPath        string              `json:"manifest_path"`
	Packages            []string            `json:"packages"`
	ProfilePackages     []string            `json:"profile_packages,omitempty"`
	EnvironmentPackages []string            `json:"environment_packages,omitempty"`
	EffectivePackages   []string            `json:"effective_packages"`
	Added               []string            `json:"added,omitempty"`
	Removed             []string            `json:"removed,omitempty"`
	Translated          map[string][]string `json:"translated,omitempty"`
	AptHints            map[string][]string `json:"apt_hints,omitempty"`
	Verified            bool                `json:"verified"`
}

// ManagePackages inspects or mutates a project's .sandclave/shell.yaml
// packages list, optionally verifying resolution before persisting.
func (s *Service) ManagePackages(ctx context.Context, req PackagesRequest) (*PackagesResult, error) {
	if s.fm == nil {
		return nil, fmt.Errorf("shell.packages: files store is disabled")
	}
	if strings.TrimSpace(req.Scope) == "" {
		return nil, fmt.Errorf("shell.packages: no scope in context")
	}
	project := firstNonEmpty(req.Project, req.Profile.Project, DefaultProject)
	if err := validProject(project); err != nil {
		return nil, err
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "list"
	}
	switch action {
	case "list", "add", "install", "remove", "uninstall", "set", "replace", "clear":
	default:
		return nil, fmt.Errorf("shell.packages: unsupported action %q (want list, add, remove, set, or clear)", req.Action)
	}

	man, err := s.manifest(ctx, req.Scope, project)
	if err != nil {
		return nil, err
	}
	envName := firstNonEmpty(man.Environment, req.Profile.Environment)
	var envPkgs []string
	if envName != "" && s.envs != nil {
		if spec, ok := s.envs.Spec(envName); ok {
			envPkgs = append(envPkgs, spec.Packages...)
		}
	}

	rawInput := append([]string(nil), req.Packages...)
	var translated map[string][]string
	var aptHints map[string][]string
	if req.TranslateApt && (action == "add" || action == "install" || action == "set" || action == "replace") {
		rawInput, translated = nixpkg.TranslateAptPackages(rawInput)
	} else if action == "add" || action == "install" || action == "set" || action == "replace" {
		aptHints = nixpkg.AptHints(rawInput)
	}

	maxPkgs := s.maxPackages
	if maxPkgs <= 0 {
		maxPkgs = nixpkg.DefaultMaxPackages
	}

	currentMan, err := nixpkg.NormalizePackages(man.Packages, maxPkgs)
	if err != nil {
		return nil, err
	}

	var nextMan []string
	var added []string
	var removed []string

	switch action {
	case "list":
		nextMan = currentMan
	case "add", "install":
		normReq, nerr := nixpkg.NormalizePackages(rawInput, maxPkgs)
		if nerr != nil {
			return nil, nerr
		}
		if len(normReq) == 0 {
			return nil, fmt.Errorf("shell.packages: action %q requires at least one package", action)
		}
		curSet := stringSet(currentMan)
		for _, p := range normReq {
			if !curSet[p] {
				added = append(added, p)
			}
		}
		combined := append(append([]string(nil), currentMan...), normReq...)
		nextMan, err = nixpkg.NormalizePackages(combined, maxPkgs)
		if err != nil {
			return nil, err
		}
	case "remove", "uninstall":
		normReq, nerr := nixpkg.NormalizePackages(rawInput, maxPkgs)
		if nerr != nil {
			return nil, nerr
		}
		if len(normReq) == 0 {
			return nil, fmt.Errorf("shell.packages: action %q requires at least one package", action)
		}
		remSet := stringSet(normReq)
		for _, p := range currentMan {
			if remSet[p] {
				removed = append(removed, p)
			} else {
				nextMan = append(nextMan, p)
			}
		}
	case "set", "replace":
		normReq, nerr := nixpkg.NormalizePackages(rawInput, maxPkgs)
		if nerr != nil {
			return nil, nerr
		}
		curSet := stringSet(currentMan)
		nextSet := stringSet(normReq)
		for _, p := range normReq {
			if !curSet[p] {
				added = append(added, p)
			}
		}
		for _, p := range currentMan {
			if !nextSet[p] {
				removed = append(removed, p)
			}
		}
		nextMan = normReq
	case "clear":
		removed = append(removed, currentMan...)
		nextMan = nil
	}

	mergedEffective := make([]string, 0, len(envPkgs)+len(req.Profile.Packages)+len(nextMan))
	mergedEffective = append(mergedEffective, envPkgs...)
	mergedEffective = append(mergedEffective, req.Profile.Packages...)
	mergedEffective = append(mergedEffective, nextMan...)
	effective, err := nixpkg.NormalizePackages(mergedEffective, maxPkgs)
	if err != nil {
		return nil, err
	}
	if err := nixpkg.CheckPolicy(effective, s.allowPackages, s.denyPackages); err != nil {
		return nil, err
	}

	verified := false
	isMutating := action != "list"
	if req.Verify && (action == "add" || action == "install" || action == "set" || action == "replace") && len(effective) > 0 {
		if err := s.Available(); err != nil {
			return nil, err
		}
		res, rerr := s.Run(ctx, Request{
			Scope:           req.Scope,
			Owner:           req.Owner,
			Agent:           req.Agent,
			UserUUID:        req.UserUUID,
			MembershipUUID:  req.MembershipUUID,
			Command:         ":",
			Profile:         req.Profile,
			Project:         project,
			Packages:        effective,
			ReplacePackages: true,
		})
		if rerr != nil {
			return nil, fmt.Errorf("shell.packages: verification failed: %w", rerr)
		}
		if res == nil || res.ExitCode != 0 {
			stderr := ""
			if res != nil {
				stderr = strings.TrimSpace(res.Stderr)
			}
			return nil, fmt.Errorf("shell.packages: verification exited %d: %s", func() int {
				if res == nil {
					return -1
				}
				return res.ExitCode
			}(), stderr)
		}
		verified = true
	}

	if isMutating {
		man.Packages = nextMan
		raw, merr := yaml.Marshal(&man)
		if merr != nil {
			return nil, fmt.Errorf("shell.packages: encode %s: %w", ManifestPath, merr)
		}
		if _, perr := s.fm.Put(ctx, req.Scope, project, ManifestPath, bytes.NewReader(raw), "application/yaml"); perr != nil {
			return nil, fmt.Errorf("shell.packages: write %s: %w", ManifestPath, perr)
		}
	}

	normEnv, _ := nixpkg.NormalizePackages(envPkgs, maxPkgs)
	normProf, _ := nixpkg.NormalizePackages(req.Profile.Packages, maxPkgs)
	if nextMan == nil {
		nextMan = []string{}
	}
	if effective == nil {
		effective = []string{}
	}
	return &PackagesResult{
		OK:                  true,
		Action:              action,
		Project:             project,
		ManifestPath:        ManifestPath,
		Packages:            nextMan,
		ProfilePackages:     normProf,
		EnvironmentPackages: normEnv,
		EffectivePackages:   effective,
		Added:               added,
		Removed:             removed,
		Translated:          translated,
		AptHints:            aptHints,
		Verified:            verified,
	}, nil
}

func stringSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]bool, len(items))
	for _, item := range items {
		m[item] = true
	}
	return m
}

var _ = errors.New
