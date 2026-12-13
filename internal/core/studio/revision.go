package studio

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/sandclave/sandclave/internal/config"
	"gopkg.in/yaml.v3"
)

// BundleRevision covers the managed paths that StageFiles and SaveWithFiles
// replace, including both representations when switching loop modes.
func (w *Workspace) BundleRevision(name string, spawn bool) (string, error) {
	if w.Mode() == "" || !studioNameRe.MatchString(name) {
		return "", nil
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q %t\n", name, spawn)
	roots := []string{w.loopFilePathFor(name, spawn), w.loopDirPath(name, spawn), w.promptPathFor(name, spawn)}
	if w.ConfigDir != "" {
		roots = append(roots, w.profilePathFor(name, spawn))
	} else {
		// Saving a sibling in the same YAML file need not invalidate this agent.
		node, err := w.configRoot()
		if err != nil {
			return "", err
		}
		keys := []string{"agents", name}
		if spawn {
			keys = []string{"profiles", "agent", name}
		}
		for _, key := range keys {
			node = config.MapValue(node, key)
			if node == nil {
				break
			}
		}
		data, err := yaml.Marshal(node)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%x\n", sha256.Sum256(data))
	}
	for i, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if path == root && os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "%d %q\n", i, rel)
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return fmt.Errorf("unsupported file in managed bundle: %s", rel)
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			content := sha256.New()
			if _, err = io.Copy(content, f); err != nil {
				return err
			}
			h.Write(content.Sum(nil))
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
