// Package credentials provides an encrypted-at-rest, per-tenant store of API
// keys and other secrets, keyed by (user_uuid, service). A script loop never
// touches the secret: it references a credential by {service=...} on an op,
// and Go resolves it to the real value at request time.
//
// The master key is supplied by the operator (from an env var at boot) and
// used to AES-GCM encrypt each secret. A distinct random nonce is stored per
// record, so identical secrets produce different ciphertext.
package credentials

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

// Store is an encrypted credential store on the engine's SQL store: a local
// file on one machine, or the shared server a fleet agrees on.
type Store struct {
	st     *storedb.DB
	aesgcm cipher.AEAD
	path   string
	log    *slog.Logger
}

// Secret is a resolved credential ready to inject into an HTTP request.
type Secret struct {
	Value        string   // the real API key / token
	Header       string   // header name to set, e.g. "Authorization"
	Scheme       string   // scheme prefix, e.g. "Bearer" (may be "")
	AllowedHosts []string // optional host/suffix allowlist pinned to this credential
}

// ServiceRef is a credential's metadata — never its value — used by the admin
// list endpoint. Fingerprint is the last 4 characters of the secret (the same
// convention as Stripe/GitHub), enough to tell two keys apart without
// revealing anything usable.
type ServiceRef struct {
	Service      string   `json:"service"`
	Kind         string   `json:"kind"`
	Header       string   `json:"header,omitempty"`
	Scheme       string   `json:"scheme,omitempty"`
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
	Fingerprint  string   `json:"fingerprint,omitempty"`
	CreatedAt    int64    `json:"created_at"`
	UpdatedAt    int64    `json:"updated_at"`
}

// Open opens (creating if needed) the credential store at target: a SQLite file
// path, or a PostgreSQL DSN. A fleet points every instance at the same server,
// so a key an operator adds on one instance resolves on all of them. masterKey
// is any non-empty string; it is hashed to a 32-byte AES key. A wrong key
// produces a hard decrypt error on first read, not silent data.
func Open(target string, masterKey string, log *slog.Logger) (*Store, error) {
	if masterKey == "" {
		return nil, fmt.Errorf("credentials: master key is empty")
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	st, err := storedb.Open(target)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	key := sha256.Sum256([]byte(masterKey))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("credentials: cipher: %w", err)
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("credentials: gcm: %w", err)
	}
	s := &Store{st: st, aesgcm: aesgcm, path: st.Target(), log: log.With("module", "credentials")}
	if err := s.migrate(); err != nil {
		_ = st.Close()
		return nil, err
	}
	return s, nil
}

// schema is the credential table, written once for both backends.
//
// The ciphertext column is TEXT, not a binary type: the stored value is
// base64 of nonce||ciphertext, which is what makes it the same bytes in a
// SQLite file and in a server, and legible to whoever is looking at the
// database. (A BLOB column in an existing file keeps working — a declared type
// only sets SQLite's affinity, and TEXT is the affinity these bytes want.)
var schema = []string{
	`CREATE TABLE IF NOT EXISTS credentials (
		user_uuid  TEXT NOT NULL,
		service    TEXT NOT NULL,
		kind       TEXT NOT NULL,
		secret     TEXT NOT NULL,
		header     TEXT NOT NULL DEFAULT 'Authorization',
		scheme     TEXT NOT NULL DEFAULT 'Bearer',
		created_at BIGINT NOT NULL,
		updated_at BIGINT NOT NULL,
		revoked    INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (user_uuid, service)
	);`,
}

func (s *Store) migrate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.st.ExecDDL(ctx, schema...); err != nil {
		return err
	}
	return s.st.EnsureColumn(ctx, "credentials", "allowed_hosts", "TEXT NOT NULL DEFAULT ''")
}

// EnsureSchema creates the credential table without opening a usable store.
// The store migration uses it to prepare a destination: ciphertext is copied
// as bytes and never decrypted, so no master key is involved.
func EnsureSchema(target string, log *slog.Logger) error {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	st, err := storedb.Open(target)
	if err != nil {
		return fmt.Errorf("credentials: %w", err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return st.ExecDDL(ctx, schema...)
}

// Close releases the store's hold on the connection pool.
func (s *Store) Close() error { return s.st.Close() }

// Put upserts a credential. When header is empty it defaults to "Authorization"
// (and an empty scheme defaults to "Bearer"); custom headers keep an empty
// scheme verbatim so schemeless headers such as X-API-Key omit a prefix.
// empty userUUID stores the credential engine-wide (the CLI and the lazy
// config resolver use this tenancy); per-user records use the caller's UUID.
func (s *Store) Put(ctx context.Context, userUUID, service, kind, secret, header, scheme string) error {
	return s.PutWithHosts(ctx, userUUID, service, kind, secret, header, scheme, nil)
}

// PutWithHosts upserts a credential with optional allowed_hosts pinning.
func (s *Store) PutWithHosts(ctx context.Context, userUUID, service, kind, secret, header, scheme string, allowedHosts []string) error {
	if service == "" || secret == "" {
		return fmt.Errorf("credentials: service and secret are required")
	}
	if header == "" {
		header = "Authorization"
		if scheme == "" {
			scheme = "Bearer"
		}
	}
	ct, err := s.encrypt(secret, userUUID, service)
	if err != nil {
		return err
	}
	var cleanHosts []string
	for _, h := range allowedHosts {
		if t := strings.TrimSpace(h); t != "" {
			cleanHosts = append(cleanHosts, t)
		}
	}
	hostsJSON := ""
	if len(cleanHosts) > 0 {
		b, _ := json.Marshal(cleanHosts)
		hostsJSON = string(b)
	}
	now := time.Now().Unix()
	// string(ct), not ct: the column is text, and a []byte handed to a text
	// column is a bytea on a server — which PostgreSQL refuses rather than
	// casting. The bytes are the same either way.
	_, err = s.st.Exec(ctx, `
		INSERT INTO credentials (user_uuid, service, kind, secret, header, scheme, allowed_hosts, created_at, updated_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(user_uuid, service) DO UPDATE SET
			kind = excluded.kind,
			secret = excluded.secret,
			header = excluded.header,
			scheme = excluded.scheme,
			allowed_hosts = excluded.allowed_hosts,
			updated_at = excluded.updated_at,
			revoked = 0`,
		userUUID, service, kind, string(ct), header, scheme, hostsJSON, now, now)
	if err != nil {
		return fmt.Errorf("credentials: put %s/%s: %w", userUUID, service, err)
	}
	return nil
}

// Get returns the resolved secret for (userUUID, service). ok=false when the
// credential is absent or revoked. A wrong master key surfaces as an error.
func (s *Store) Get(ctx context.Context, userUUID, service string) (Secret, bool, error) {
	var (
		ctBlob    []byte
		header    string
		scheme    string
		hostsJSON string
		rev       int
	)
	err := s.st.QueryRow(ctx,
		`SELECT secret, header, scheme, allowed_hosts, revoked FROM credentials WHERE user_uuid = ? AND service = ?`,
		userUUID, service).Scan(&ctBlob, &header, &scheme, &hostsJSON, &rev)
	if err == sql.ErrNoRows {
		return Secret{}, false, nil
	}
	if err != nil {
		return Secret{}, false, fmt.Errorf("credentials: get %s/%s: %w", userUUID, service, err)
	}
	if rev != 0 {
		return Secret{}, false, nil
	}
	val, err := s.decrypt(ctBlob, userUUID, service)
	if err != nil {
		return Secret{}, false, fmt.Errorf("credentials: decrypt %s/%s: %w (master key mismatch?)", userUUID, service, err)
	}
	var hosts []string
	if hostsJSON != "" {
		_ = json.Unmarshal([]byte(hostsJSON), &hosts)
	}
	return Secret{Value: val, Header: header, Scheme: scheme, AllowedHosts: hosts}, true, nil
}

// Delete removes a credential (revocation). Idempotent.
func (s *Store) Delete(ctx context.Context, userUUID, service string) error {
	_, err := s.st.Exec(ctx,
		`DELETE FROM credentials WHERE user_uuid = ? AND service = ?`, userUUID, service)
	if err != nil {
		return fmt.Errorf("credentials: delete %s/%s: %w", userUUID, service, err)
	}
	return nil
}

// DeleteUser removes every credential belonging to one profile. It is the
// credential half of tenant deletion; the engine-wide bucket (user_uuid="") is
// never touched.
func (s *Store) DeleteUser(ctx context.Context, userUUID string) error {
	if userUUID == "" {
		return fmt.Errorf("credentials: refusing to delete the engine-wide bucket")
	}
	if _, err := s.st.Exec(ctx, `DELETE FROM credentials WHERE user_uuid = ?`, userUUID); err != nil {
		return fmt.Errorf("credentials: delete user %s: %w", userUUID, err)
	}
	return nil
}

// List returns service metadata (never values) for a user.
func (s *Store) List(ctx context.Context, userUUID string) ([]ServiceRef, error) {
	rows, err := s.st.Query(ctx,
		`SELECT service, kind, header, scheme, allowed_hosts, secret, created_at, updated_at FROM credentials WHERE user_uuid = ? AND revoked = 0 ORDER BY service`,
		userUUID)
	if err != nil {
		return nil, fmt.Errorf("credentials: list %s: %w", userUUID, err)
	}
	defer rows.Close()
	out := []ServiceRef{}
	for rows.Next() {
		var r ServiceRef
		var hostsJSON string
		var ctBlob []byte
		if err := rows.Scan(&r.Service, &r.Kind, &r.Header, &r.Scheme, &hostsJSON, &ctBlob, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("credentials: list scan: %w", err)
		}
		if hostsJSON != "" {
			_ = json.Unmarshal([]byte(hostsJSON), &r.AllowedHosts)
		}
		// Best-effort fingerprint: a decrypt failure (wrong master key) must
		// not fail the listing — the row just shows no fingerprint.
		if val, err := s.decrypt(ctBlob, userUUID, r.Service); err == nil && len(val) >= 4 {
			r.Fingerprint = "…" + val[len(val)-4:]
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListUsers returns the distinct user UUIDs that hold at least one
// non-revoked credential, for the admin UI's per-user browsing.
func (s *Store) ListUsers(ctx context.Context) ([]string, error) {
	rows, err := s.st.Query(ctx,
		`SELECT DISTINCT user_uuid FROM credentials WHERE revoked = 0 ORDER BY user_uuid`)
	if err != nil {
		return nil, fmt.Errorf("credentials: list users: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, fmt.Errorf("credentials: list users scan: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// encrypt returns base64(nonce || ciphertext). The nonce is random per record.
func credentialAAD(user, service string) []byte {
	return []byte(fmt.Sprintf("%d:%s%s", len(user), user, service))
}
func (s *Store) encrypt(plaintext, user, service string) ([]byte, error) {
	nonce := make([]byte, s.aesgcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("credentials: nonce: %w", err)
	}
	ct := s.aesgcm.Seal(nonce, nonce, []byte(plaintext), credentialAAD(user, service))
	// Store as base64 text so the BLOB is opaque in sqlite and tooling.
	enc := base64.StdEncoding.EncodeToString(ct)
	return []byte("v2:" + enc), nil
}

func (s *Store) decrypt(b []byte, user, service string) (string, error) {
	// Legacy rows use nil AAD until their next rotation.
	var aad []byte
	if len(b) >= 3 && string(b[:3]) == "v2:" {
		aad = credentialAAD(user, service)
		b = b[3:]
	}
	ct, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	ns := s.aesgcm.NonceSize()
	if len(ct) < ns {
		return "", fmt.Errorf("ciphertext too short")
	}
	nonce, body := ct[:ns], ct[ns:]
	pt, err := s.aesgcm.Open(nil, nonce, body, aad)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
