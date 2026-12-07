package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

var envRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

func expandEnv(b []byte) []byte {
	return envRe.ReplaceAllFunc(b, func(m []byte) []byte {
		parts := envRe.FindSubmatch(m)
		if v, ok := os.LookupEnv(string(parts[1])); ok {
			return []byte(v)
		}
		if parts[2] != nil {
			return parts[2]
		}
		return nil
	})
}

// ExpandEnv resolves ${VAR} (and ${VAR:-default}) references in config bytes
// against the process environment, leaving everything else alone.
//
// It is the same expansion Load applies to a config file before decoding, and
// it is exported so a caller that has to reason about a value's pre-expansion
// text can ask the question exactly rather than approximating it. The console
// uses it to decide whether a live model key is still the file's placeholder —
// which it must write back as written — or a value the operator has since
// replaced, which it must write as given.
func ExpandEnv(b []byte) []byte { return expandEnv(b) }

func Load(path string) (*Config, error) {
	return LoadWithStorageBase(path, "")
}

// LoadWithStorageBase loads a single-file config where relative assets resolve
// against filepath.Dir(path) and local storage/database paths resolve against
// storageDir (falling back to filepath.Dir(path) when empty).
func LoadWithStorageBase(path, storageDir string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := decodeStrictRaw(b, &c, path); err != nil {
		return nil, err
	}
	expandDeferredSecrets(&c)
	if err := validate(path, &c); err != nil {
		return nil, err
	}
	assetDir := filepath.Dir(path)
	if storageDir == "" {
		storageDir = assetDir
	}
	// Every relative path in a single-file config resolves against that file's
	// directory, exactly as it does in a config directory. Without this, the
	// same config validated when the CLI changed into its directory and failed
	// at boot when the engine was started from elsewhere.
	rebaseAssetPaths(assetDir, &c)
	rebaseStoragePaths(storageDir, &c)
	if err := resolvePrompts(&c); err != nil {
		return nil, err
	}
	c.Epoch = ComputeEpoch(path)
	return &c, nil
}

// ComputeEpoch hashes the configuration fragments, in the order they are
// applied, so a fleet can tell whether every instance loaded the same
// deployment. The raw bytes are hashed — before ${VAR} expansion — so rotating
// a secret leaves the epoch alone while any change to shape moves it. File
// names are part of the hash because moving a setting between fragments is a
// change even when the merged result is identical.
func ComputeEpoch(files ...string) string {
	h := sha256.New()
	for _, f := range files {
		if f == "" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue // a fragment that is absent contributes nothing
		}
		// The name participates in the hash: moving a setting between fragments
		// is a change even when the merged result is identical. NUL separates
		// the fields so no concatenation can alias another.
		h.Write([]byte(filepath.Base(f)))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// resolvePrompts fills each registry entry's Content with its resolved text:
// the literal inline/text value, or the contents of the file: path (already
// rebased against the config base). An unreadable file is a boot error, so a
// missing prompt never degrades into a silently empty system prompt.
func resolvePrompts(c *Config) error {
	for name, p := range c.Prompts {
		switch {
		case p.File != "":
			b, err := os.ReadFile(p.File)
			if err != nil {
				return fmt.Errorf("prompt %q: read %s: %w", name, p.File, err)
			}
			p.Content = string(b)
		case p.Inline != "":
			p.Content = p.Inline
		case p.Text != "":
			p.Content = p.Text
		}
		c.Prompts[name] = p
	}
	return nil
}

// decodeStrict decodes one YAML document with KnownFields validation after
// environment expansion. Used by the single-file path.
func decodeStrict(data []byte, v any, label string) error {
	dec := yaml.NewDecoder(bytes.NewReader(expandEnv(data)))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse %s: %w", label, err)
	}
	return nil
}

// decodeStrictRaw decodes one YAML document with KnownFields validation but
// NO environment expansion: secret fields keep their raw reference (${VAR} /
// cred:<service>) for lazy resolution, and the configdir loader expands the
// non-secret fields structurally after the merge.
func decodeStrictRaw(data []byte, v any, label string) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse %s: %w", label, err)
	}
	return nil
}

// one SQLite file beside the blobs.
const defaultPersistence = "sqlite://./data/sandclave.db"

// Topology returns the deployment tier: "single" when runtime.topology is
// unset, otherwise the configured value. It is the one place the rest of the
// engine asks which tier it is running as, so an unset key cannot be read
// differently by two callers.
func (c *Config) Topology() string {
	switch t := strings.ToLower(strings.TrimSpace(c.Runtime.Topology)); t {
	case "", "single":
		return "single"
	default:
		return t
	}
}

// IsRegional reports whether this instance is part of a regional cell.
func (c *Config) IsRegional() bool { return c.Topology() == "regional" }

// ConfigStoreMode returns "file" (default) or "database".
func (c *Config) ConfigStoreMode() string {
	switch cs := strings.ToLower(strings.TrimSpace(c.Runtime.ConfigStore)); cs {
	case "database":
		return "database"
	default:
		return "file"
	}
}

// ShutdownGrace returns the drain window before shutdown: the configured value,
// or the tier's default (5s regional, 0 single). A value that does not parse is
// 0 here; validation refuses it with a message naming the setting.
func (c *Config) ShutdownGrace() time.Duration {
	raw := strings.TrimSpace(c.Runtime.ShutdownGrace)
	if raw == "" {
		if c.IsRegional() {
			return 5 * time.Second
		}
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0
	}
	return d
}

// PersistencePath is the runtime store's target, resolved to the address its
// backend opens: a file path for SQLite, a DSN for PostgreSQL.
func (c *Config) PersistencePath() string {
	p := c.Runtime.Persistence
	if p == "" {
		p = defaultPersistence
	}
	return storeAddress(p)
}

// storeAddress resolves a store target to what its backend opens, and returns
// it as written when it will not parse: validation has already refused that
// configuration with a message naming the setting, and this is not the place a
// boot should die with a second, worse one.
func storeAddress(target string) string {
	t, err := storedb.ParseTarget(target, storedb.BackendSQLite, storedb.BackendPostgres)
	if err != nil {
		return strings.TrimSpace(target)
	}
	return t.Address
}

// ClusterStore returns where deployment-shared lease and session-inbox state
// lives (always runtime.persistence).
func (c *Config) ClusterStore() string {
	return c.PersistencePath()
}

// DataDir is the directory local blobs (media, files) default to. It is the
// persistence directory when the runtime store is a SQLite file — the two live
// together — and "./data" when persistence is a server DSN, where there is no
// local directory to sit beside. A target that will not parse takes the same
// answer: validation refuses it before anything reads this.
func (c *Config) DataDir() string {
	t, err := storedb.ParseTarget(c.Runtime.Persistence, storedb.BackendSQLite, storedb.BackendPostgres)
	if err != nil || t.Backend != storedb.BackendSQLite {
		return "./data"
	}
	dir := filepath.Dir(t.Address)
	if dir == "" || dir == "." {
		return "./data"
	}
	return dir
}

// IdentityStore returns where the identity registry keeps its data: a SQLite
// file path, or a PostgreSQL DSN. It follows runtime.persistence unless the
// identity block names its own target, so a deployment that points the runtime
// store at a server gets shared identities — and shared user scopes — without
// saying so twice.
func (c *Config) IdentityStore() string {
	if c.Runtime.Identity.Persistence != "" {
		return storeAddress(c.Runtime.Identity.Persistence)
	}
	return c.storeBesideRuntime("identity.db")
}

// CredentialsStore returns where the credential store keeps its data, resolved
// on the same rule as IdentityStore: an explicit target wins, otherwise it
// follows the runtime store — one file per store on one machine, one server for
// a fleet.
func (c *Config) CredentialsStore() string {
	if c.Runtime.Credentials.Persistence != "" {
		return storeAddress(c.Runtime.Credentials.Persistence)
	}
	return c.storeBesideRuntime("credentials.db")
}

// CellsStore returns where the virtual-cell registry keeps its data: an
// explicit runtime.cells.persistence target wins, otherwise it shares
// runtime.persistence.
func (c *Config) CellsStore() string {
	if strings.TrimSpace(c.Runtime.Cells.Persistence) != "" {
		return storeAddress(c.Runtime.Cells.Persistence)
	}
	return c.PersistencePath()
}

// storeBesideRuntime resolves a per-store target from the runtime persistence
// target: the same DSN when persistence is a server, else a sibling file in the
// persistence directory.
func (c *Config) storeBesideRuntime(name string) string {
	p := c.PersistencePath()
	if t, err := storedb.ParseTarget(p, storedb.BackendSQLite, storedb.BackendPostgres); err == nil && t.Backend != storedb.BackendSQLite {
		return t.Address
	}
	dir := filepath.Dir(p)
	if dir == "" || dir == "." {
		return name
	}
	return filepath.Join(dir, name)
}

// SameStoreTarget reports whether two store targets name the same store. For
// PostgreSQL that means the same host, port and database — the credentials and
// connection parameters in a DSN do not change which database it is. For SQLite
// it means the same cleaned absolute path. A target that will not parse is only
// equal to itself as written.
//
// It exists for the regional tier's "must be one store" rules, where two
// spellings of the same DSN are the same store and two databases on one server
// are not.
func SameStoreTarget(a, b string) bool {
	ta, errA := storedb.ParseTarget(a, storedb.BackendSQLite, storedb.BackendPostgres)
	tb, errB := storedb.ParseTarget(b, storedb.BackendSQLite, storedb.BackendPostgres)
	if errA != nil || errB != nil {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	if ta.Backend != tb.Backend {
		return false
	}
	if ta.Backend == storedb.BackendPostgres {
		ka, okA := postgresDatabaseKey(ta.Address)
		kb, okB := postgresDatabaseKey(tb.Address)
		if okA && okB {
			return ka == kb
		}
		return ta.Address == tb.Address
	}
	return sameFilePath(ta.Address, tb.Address)
}

// SamePostgresServer reports whether two targets are on the same PostgreSQL
// server (host and port), ignoring which database they name. A target that is
// not a PostgreSQL DSN, or a DSN shape this helper cannot read, reports false:
// the callers warn about a possible mistake, and a warning that fires when it
// cannot tell is safer than silence.
func SamePostgresServer(a, b string) bool {
	ka, okA := postgresServerKey(a)
	kb, okB := postgresServerKey(b)
	return okA && okB && ka == kb
}

// postgresDatabaseKey canonicalises a PostgreSQL DSN to host:port/database.
func postgresDatabaseKey(target string) (string, bool) {
	server, db, ok := splitPostgresDSN(target)
	if !ok {
		return "", false
	}
	return server + "/" + db, true
}

// postgresServerKey canonicalises a PostgreSQL DSN to host:port.
func postgresServerKey(target string) (string, bool) {
	server, _, ok := splitPostgresDSN(target)
	return server, ok
}

// splitPostgresDSN reads the host, port and database out of a URL-form
// PostgreSQL DSN. The keyword=value form pgx also accepts is not parsed: it is
// rare in this config and an unparsed target simply compares by its full
// string, which is the conservative answer.
func splitPostgresDSN(target string) (server, database string, ok bool) {
	t, err := storedb.ParseTarget(target, storedb.BackendSQLite, storedb.BackendPostgres)
	if err != nil || t.Backend != storedb.BackendPostgres {
		return "", "", false
	}
	u, err := url.Parse(t.Address)
	if err != nil || u.Hostname() == "" {
		return "", "", false
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	server = strings.ToLower(u.Hostname()) + ":" + port
	database = strings.TrimPrefix(u.Path, "/")
	return server, database, true
}

// sameFilePath reports whether two SQLite paths name the same file.
func sameFilePath(a, b string) bool {
	abs := func(p string) string {
		if v, err := filepath.Abs(p); err == nil {
			p = v
		}
		return filepath.Clean(p)
	}
	return abs(a) == abs(b)
}

// CredentialsMasterKeyEnv returns the env var holding the credential master
// key, defaulting to CREDENTIALS_MASTER_KEY.
func (c *Config) CredentialsMasterKeyEnv() string {
	if c.Runtime.Credentials.MasterKeyEnv != "" {
		return c.Runtime.Credentials.MasterKeyEnv
	}
	return "CREDENTIALS_MASTER_KEY"
}
