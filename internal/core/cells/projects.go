package cells

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// ProjectRecord stores one named project inside a virtual cell.
type ProjectRecord struct {
	CellID      string   `json:"cell_id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Packages    []string `json:"packages,omitempty"`
	Prompts     []string `json:"prompts,omitempty"`
	UpdatedAt   int64    `json:"updated_at"`
}

func (s *Store) ListProjects(ctx context.Context, cellID string) ([]ProjectRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT cell_id, name, description, packages_json, prompts_json, updated_at
		FROM cell_projects WHERE cell_id = ? ORDER BY name ASC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectRecord{}
	for rows.Next() {
		var r ProjectRecord
		var pkgJSON, promptJSON string
		if err := rows.Scan(&r.CellID, &r.Name, &r.Description, &pkgJSON, &promptJSON, &r.UpdatedAt); err != nil {
			return nil, err
		}
		if pkgJSON != "" {
			_ = json.Unmarshal([]byte(pkgJSON), &r.Packages)
		}
		if promptJSON != "" {
			_ = json.Unmarshal([]byte(promptJSON), &r.Prompts)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetProject(ctx context.Context, cellID, name string) (ProjectRecord, error) {
	var r ProjectRecord
	var pkgJSON, promptJSON string
	err := s.db.QueryRow(ctx, `
		SELECT cell_id, name, description, packages_json, prompts_json, updated_at
		FROM cell_projects WHERE cell_id = ? AND name = ?`, cellID, name).
		Scan(&r.CellID, &r.Name, &r.Description, &pkgJSON, &promptJSON, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return ProjectRecord{}, ErrNotFound
	}
	if err != nil {
		return ProjectRecord{}, err
	}
	if pkgJSON != "" {
		_ = json.Unmarshal([]byte(pkgJSON), &r.Packages)
	}
	if promptJSON != "" {
		_ = json.Unmarshal([]byte(promptJSON), &r.Prompts)
	}
	return r, nil
}

func (s *Store) PutProject(ctx context.Context, r ProjectRecord) (ProjectRecord, error) {
	if !ValidResourceName(r.Name) {
		return ProjectRecord{}, fmt.Errorf("invalid project name %q", r.Name)
	}
	r.UpdatedAt = s.now().Unix()
	pkgB, err := json.Marshal(r.Packages)
	if err != nil {
		return ProjectRecord{}, err
	}
	if r.Packages == nil {
		pkgB = []byte("[]")
	}
	promptB, err := json.Marshal(r.Prompts)
	if err != nil {
		return ProjectRecord{}, err
	}
	if r.Prompts == nil {
		promptB = []byte("[]")
	}
	if _, err := s.db.Exec(ctx, `
		INSERT INTO cell_projects (cell_id, name, description, packages_json, prompts_json, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (cell_id, name) DO UPDATE SET
			description = excluded.description,
			packages_json = excluded.packages_json,
			prompts_json = excluded.prompts_json,
			updated_at = excluded.updated_at`,
		r.CellID, r.Name, r.Description, string(pkgB), string(promptB), r.UpdatedAt,
	); err != nil {
		return ProjectRecord{}, err
	}
	s.emit(ctx, Event{CellID: r.CellID, Kind: "project", Name: r.Name})
	return r, nil
}

func (s *Store) DeleteProject(ctx context.Context, cellID, name string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_projects WHERE cell_id = ? AND name = ?`, cellID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "project", Name: name})
	return nil
}
