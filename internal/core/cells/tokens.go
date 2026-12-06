package cells

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const tokenPrefix = "afc_"

// TokenMeta describes a minted cell bearer token without exposing its secret.
type TokenMeta struct {
	ID         string `json:"id"`
	CellID     string `json:"cell_id"`
	Label      string `json:"label"`
	Scopes     string `json:"scopes"`
	ExpiresAt  int64  `json:"expires_at"`
	Revoked    bool   `json:"revoked"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

// TokenVerification describes the result of validating a bearer token.
type TokenVerification struct {
	Valid     bool
	Suspended bool
	CellID    string
	TokenID   string
	Scopes    string
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hexHash(sum[:])
}

// MintToken creates a new cell-scoped bearer token and returns the plaintext
// token once alongside its stored metadata.
func (s *Store) MintToken(ctx context.Context, cellID, label string, ttl time.Duration) (string, TokenMeta, error) {
	if _, err := s.GetCell(ctx, cellID); err != nil {
		return "", TokenMeta{}, err
	}
	randPart, err := generateID(32)
	if err != nil {
		return "", TokenMeta{}, err
	}
	raw := tokenPrefix + randPart
	now := s.now().Unix()
	var exp int64
	if ttl > 0 {
		exp = now + int64(ttl.Seconds())
	}
	meta := TokenMeta{
		ID:        "ctk_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12],
		CellID:    cellID,
		Label:     strings.TrimSpace(label),
		Scopes:    "admin",
		ExpiresAt: exp,
		CreatedAt: now,
	}
	if _, err := s.db.Exec(ctx, `
		INSERT INTO cell_tokens (id, cell_id, label, token_hash, scopes, expires_at, revoked, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?, 0)`,
		meta.ID, meta.CellID, meta.Label, hashToken(raw), meta.Scopes, meta.ExpiresAt, meta.CreatedAt,
	); err != nil {
		return "", TokenMeta{}, fmt.Errorf("mint cell token: %w", err)
	}
	return raw, meta, nil
}

// VerifyToken checks whether rawToken corresponds to a non-revoked, non-expired
// cell token and inspects the parent cell's active/suspended status.
func (s *Store) VerifyToken(ctx context.Context, rawToken string) (TokenVerification, error) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, tokenPrefix) {
		return TokenVerification{}, nil
	}
	var res TokenVerification
	var exp int64
	var revoked int
	var status string
	err := s.db.QueryRow(ctx, `
		SELECT t.id, t.cell_id, t.scopes, t.expires_at, t.revoked, c.status
		FROM cell_tokens t
		JOIN cells c ON c.id = t.cell_id
		WHERE t.token_hash = ?`, hashToken(rawToken)).
		Scan(&res.TokenID, &res.CellID, &res.Scopes, &exp, &revoked, &status)
	if err == sql.ErrNoRows {
		return TokenVerification{}, nil
	}
	if err != nil {
		return TokenVerification{}, err
	}
	now := s.now().Unix()
	if revoked != 0 || (exp > 0 && now >= exp) {
		return TokenVerification{}, nil
	}
	if status != StatusActive {
		res.Suspended = true
		return res, nil
	}
	res.Valid = true
	_, _ = s.db.Exec(ctx, `UPDATE cell_tokens SET last_used_at = ? WHERE id = ?`, now, res.TokenID)
	return res, nil
}

// ListTokens lists metadata for all tokens minted for cellID.
func (s *Store) ListTokens(ctx context.Context, cellID string) ([]TokenMeta, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, cell_id, label, scopes, expires_at, revoked, created_at, last_used_at
		FROM cell_tokens WHERE cell_id = ? ORDER BY created_at DESC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenMeta{}
	for rows.Next() {
		var m TokenMeta
		var rev int
		if err := rows.Scan(&m.ID, &m.CellID, &m.Label, &m.Scopes, &m.ExpiresAt, &rev, &m.CreatedAt, &m.LastUsedAt); err != nil {
			return nil, err
		}
		m.Revoked = rev != 0
		out = append(out, m)
	}
	return out, rows.Err()
}

// RevokeToken marks a single cell token as revoked.
func (s *Store) RevokeToken(ctx context.Context, cellID, tokenID string) error {
	res, err := s.db.Exec(ctx, `UPDATE cell_tokens SET revoked = 1 WHERE cell_id = ? AND id = ?`, cellID, tokenID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RevokeAllTokens revokes every token issued to cellID.
func (s *Store) RevokeAllTokens(ctx context.Context, cellID string) error {
	_, err := s.db.Exec(ctx, `UPDATE cell_tokens SET revoked = 1 WHERE cell_id = ?`, cellID)
	return err
}
