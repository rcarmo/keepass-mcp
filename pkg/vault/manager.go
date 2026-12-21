package vault

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
	w "github.com/tobischo/gokeepasslib/v3/wrappers"
)

var (
	// ErrMissingToken indicates no MCP Bearer token was supplied.
	ErrMissingToken = errors.New("missing bearer token")
	// ErrUnauthorized indicates the MCP Bearer token failed to unlock the .kdbx database.
	ErrUnauthorized = errors.New("invalid bearer token for KeePass database")
	// ErrReadOnly indicates a mutating operation was attempted while read-only mode is enabled.
	ErrReadOnly = errors.New("vault is configured in read-only mode")
	// ErrDatabaseNotFound indicates the .kdbx file does not exist and CreateIfMissing is false.
	ErrDatabaseNotFound = errors.New("KeePass .kdbx file does not exist")
	// ErrNotFound indicates a requested entry, group, field, or attachment was not found.
	ErrNotFound = errors.New("item not found")
	// ErrAmbiguousTarget indicates multiple entries share the same canonical path.
	ErrAmbiguousTarget = errors.New("ambiguous path matches multiple entries; specify UUID")
	// ErrConflict indicates create_only or overwrite=false encountered an existing item.
	ErrConflict = errors.New("item already exists")
)

type tokenCtxKey struct{}

// WithToken attaches the request's raw Bearer token (in-memory only) to ctx.
func WithToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, tokenCtxKey{}, token)
}

// TokenFromContext retrieves the Bearer token attached to ctx.
func TokenFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tok, _ := ctx.Value(tokenCtxKey{}).(string)
	return tok
}

// Config configures a KeePass .kdbx VaultManager.
type Config struct {
	KDBXPath         string
	KeyFilePath      string
	ReadOnly         bool
	CreateIfMissing  bool
	CacheTTL         time.Duration
	MaxConcurrentKDF int
	DefaultDBName    string
}

type fileFingerprint struct {
	modTimeUnixNano int64
	size            int64
	sha256Hex       string
}

type cachedVault struct {
	tokenDigest string
	fingerprint fileFingerprint
	db          *gokeepasslib.Database
	expiresAt   time.Time
}

// Manager coordinates thread-safe, Bearer-token-authenticated access to a KeePass .kdbx file.
type Manager struct {
	cfg           Config
	processSecret [32]byte
	kdfSem        chan struct{}

	mu     sync.Mutex
	cached *cachedVault
}

// NewManager creates a new VaultManager for a .kdbx file.
func NewManager(cfg Config) (*Manager, error) {
	if strings.TrimSpace(cfg.KDBXPath) == "" {
		return nil, errors.New("KDBXPath is required")
	}
	absPath, err := filepath.Abs(cfg.KDBXPath)
	if err != nil {
		return nil, fmt.Errorf("resolve kdbx path: %w", err)
	}
	cfg.KDBXPath = absPath
	if cfg.KeyFilePath != "" {
		absKey, err := filepath.Abs(cfg.KeyFilePath)
		if err != nil {
			return nil, fmt.Errorf("resolve key-file path: %w", err)
		}
		cfg.KeyFilePath = absKey
	}
	if cfg.MaxConcurrentKDF <= 0 {
		cfg.MaxConcurrentKDF = 4
	}
	if cfg.DefaultDBName == "" {
		cfg.DefaultDBName = "KeePass Vault"
	}

	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, fmt.Errorf("generate process HMAC key: %w", err)
	}

	return &Manager{
		cfg:           cfg,
		processSecret: secret,
		kdfSem:        make(chan struct{}, cfg.MaxConcurrentKDF),
	}, nil
}

// Config returns a copy of the manager's configuration.
func (m *Manager) Config() Config {
	return m.cfg
}

// PrincipalID returns an opaque per-process HMAC digest representing the Bearer token
// without ever storing or exposing raw credential bytes.
func (m *Manager) PrincipalID(token string) string {
	mac := hmac.New(sha256.New, m.processSecret[:])
	mac.Write([]byte(token))
	sum := mac.Sum(nil)
	return "kdbx:" + hex.EncodeToString(sum[:12])
}

func (m *Manager) tokenDigest(token string) string {
	mac := hmac.New(sha256.New, m.processSecret[:])
	mac.Write([]byte("vault-unlock:"))
	mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

// Authenticate verifies that token unlocks the configured .kdbx file and returns an opaque principal name.
func (m *Manager) Authenticate(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", ErrMissingToken
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, err := m.ensureUnlockedLocked(ctx, token, false); err != nil {
		return "", err
	}
	return m.PrincipalID(token), nil
}

// Read executes fn against the unlocked KeePass database authenticated by ctx's Bearer token.
// Callers must NOT mutate db inside Read.
func (m *Manager) Read(ctx context.Context, fn func(db *gokeepasslib.Database) error) error {
	token := TokenFromContext(ctx)
	if token == "" {
		return ErrMissingToken
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	db, err := m.ensureUnlockedLocked(ctx, token, false)
	if err != nil {
		return err
	}
	return fn(db)
}

// Write executes fn against the unlocked KeePass database and atomically persists changes to disk.
// When dryRun is true, fn runs against an isolated decoded copy and nothing is written to disk.
func (m *Manager) Write(ctx context.Context, dryRun bool, fn func(db *gokeepasslib.Database) error) error {
	token := TokenFromContext(ctx)
	if token == "" {
		return ErrMissingToken
	}
	if m.cfg.ReadOnly && !dryRun {
		return ErrReadOnly
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if dryRun {
		// Decode a fresh isolated copy (or clone by re-decoding) so dry_run never dirties cached state!
		isolatedDB, _, err := m.loadFreshDatabaseLocked(ctx, token)
		if err != nil {
			return err
		}
		return fn(isolatedDB)
	}

	db, err := m.ensureUnlockedLocked(ctx, token, true)
	if err != nil {
		return err
	}

	if err := fn(db); err != nil {
		// Invalidate cache in case fn partially mutated db before returning an error.
		m.cached = nil
		return err
	}

	fp, err := m.persistDatabaseLocked(db)
	if err != nil {
		m.cached = nil
		return err
	}

	if m.cfg.CacheTTL > 0 {
		m.cached = &cachedVault{
			tokenDigest: m.tokenDigest(token),
			fingerprint: fp,
			db:          db,
			expiresAt:   time.Now().Add(m.cfg.CacheTTL),
		}
	} else {
		m.cached = nil
	}
	return nil
}

// InvalidateCache clears any cached unlocked database from memory immediately.
func (m *Manager) InvalidateCache() {
	m.mu.Lock()
	m.cached = nil
	m.mu.Unlock()
}

func (m *Manager) buildCredentials(token string) (*gokeepasslib.DBCredentials, error) {
	if m.cfg.KeyFilePath != "" {
		return gokeepasslib.NewPasswordAndKeyCredentials(token, m.cfg.KeyFilePath)
	}
	return gokeepasslib.NewPasswordCredentials(token), nil
}

func inspectDiskFile(path string) (raw []byte, fp fileFingerprint, exists bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fileFingerprint{}, false, nil
		}
		return nil, fileFingerprint{}, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fileFingerprint{}, false, err
	}
	sum := sha256.Sum256(data)
	return data, fileFingerprint{
		modTimeUnixNano: info.ModTime().UnixNano(),
		size:            int64(len(data)),
		sha256Hex:       hex.EncodeToString(sum[:]),
	}, true, nil
}

func (m *Manager) ensureUnlockedLocked(ctx context.Context, token string, forWrite bool) (*gokeepasslib.Database, error) {
	now := time.Now()
	digest := m.tokenDigest(token)

	// Fast check: stat file first to see if cache is still valid without re-running Argon2.
	if m.cached != nil && m.cfg.CacheTTL > 0 && now.Before(m.cached.expiresAt) && m.cached.tokenDigest == digest {
		if info, err := os.Stat(m.cfg.KDBXPath); err == nil {
			if info.ModTime().UnixNano() == m.cached.fingerprint.modTimeUnixNano && info.Size() == m.cached.fingerprint.size {
				m.cached.expiresAt = now.Add(m.cfg.CacheTTL)
				return m.cached.db, nil
			}
			// mtime changed; check sha256 in case timestamp touched without content change
			if raw, fp, exists, rErr := inspectDiskFile(m.cfg.KDBXPath); rErr == nil && exists && fp.sha256Hex == m.cached.fingerprint.sha256Hex {
				_ = raw
				m.cached.fingerprint = fp
				m.cached.expiresAt = now.Add(m.cfg.CacheTTL)
				return m.cached.db, nil
			}
		}
	}

	db, fp, err := m.loadOrInitDatabaseLocked(ctx, token, forWrite)
	if err != nil {
		return nil, err
	}
	if m.cfg.CacheTTL > 0 {
		m.cached = &cachedVault{
			tokenDigest: digest,
			fingerprint: fp,
			db:          db,
			expiresAt:   now.Add(m.cfg.CacheTTL),
		}
	}
	return db, nil
}

func (m *Manager) loadFreshDatabaseLocked(ctx context.Context, token string) (*gokeepasslib.Database, fileFingerprint, error) {
	return m.loadOrInitDatabaseLocked(ctx, token, false)
}

func (m *Manager) loadOrInitDatabaseLocked(ctx context.Context, token string, persistIfCreated bool) (*gokeepasslib.Database, fileFingerprint, error) {
	raw, fp, exists, err := inspectDiskFile(m.cfg.KDBXPath)
	if err != nil {
		return nil, fileFingerprint{}, fmt.Errorf("read kdbx file: %w", err)
	}
	if !exists {
		if !m.cfg.CreateIfMissing {
			return nil, fileFingerprint{}, ErrDatabaseNotFound
		}
		db, err := m.createInitialDatabase(token)
		if err != nil {
			return nil, fileFingerprint{}, err
		}
		if persistIfCreated || !m.cfg.ReadOnly {
			savedFP, err := m.persistDatabaseLocked(db)
			if err != nil {
				return nil, fileFingerprint{}, err
			}
			return db, savedFP, nil
		}
		return db, fileFingerprint{}, nil
	}

	// Acquire KDF concurrency slot before running Argon2 / AES-KDF.
	select {
	case m.kdfSem <- struct{}{}:
		defer func() { <-m.kdfSem }()
	case <-ctx.Done():
		return nil, fileFingerprint{}, ctx.Err()
	}

	creds, err := m.buildCredentials(token)
	if err != nil {
		return nil, fileFingerprint{}, fmt.Errorf("invalid key credentials: %w", err)
	}

	db := gokeepasslib.NewDatabase()
	db.Credentials = creds
	if err := gokeepasslib.NewDecoder(bytes.NewReader(raw)).Decode(db); err != nil {
		if isAuthFailure(err) {
			return nil, fileFingerprint{}, ErrUnauthorized
		}
		return nil, fileFingerprint{}, fmt.Errorf("decode kdbx: %w", err)
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return nil, fileFingerprint{}, fmt.Errorf("unlock protected entries: %w", err)
	}
	ensureRootGroupExists(db, m.cfg.DefaultDBName)
	return db, fp, nil
}

func (m *Manager) createInitialDatabase(token string) (*gokeepasslib.Database, error) {
	creds, err := m.buildCredentials(token)
	if err != nil {
		return nil, fmt.Errorf("build credentials: %w", err)
	}
	db := gokeepasslib.NewDatabase(
		gokeepasslib.WithDatabaseKDBXVersion41(),
	)
	db.Credentials = creds
	db.Content.Meta.Generator = "keepass-mcp"
	db.Content.Meta.DatabaseName = m.cfg.DefaultDBName
	db.Content.Meta.RecycleBinEnabled = w.NewBoolWrapper(true)
	db.Content.Meta.HistoryMaxItems = 10
	db.Content.Meta.HistoryMaxSize = 6 * 1024 * 1024
	db.Content.Meta.MemoryProtection.ProtectPassword = w.NewBoolWrapper(true)

	root := gokeepasslib.NewGroup()
	root.Name = m.cfg.DefaultDBName
	root.IsExpanded = w.NewBoolWrapper(true)

	// Pre-create canonical top-level namespace groups so new vaults start cleanly structured!
	for _, ns := range []struct {
		name  string
		notes string
	}{
		{"logins", "Interactive web and application username/password accounts (logins/<domain>/<account>)."},
		{"tokens", "API keys, PATs, OAuth client secrets, and webhook secrets (tokens/<provider>/<env>/<purpose>)."},
		{"infra", "Databases, brokers, cloud IAM, and infrastructure endpoints (infra/<system>/<env>/<role>)."},
		{"keys", "SSH, TLS, GPG, and Age cryptographic keys (keys/<type>/<scope>/<identity>)."},
		{"notes", "Structured Markdown secure notes, recovery kits, and licenses (notes/<category>/<topic>)."},
		{"agents", "Scoped credentials dedicated to AI agents and MCP servers (agents/<agent>/<env>/<credential>)."},
	} {
		g := gokeepasslib.NewGroup()
		g.Name = ns.name
		g.Notes = ns.notes
		g.IsExpanded = w.NewBoolWrapper(true)
		root.Groups = append(root.Groups, g)
	}

	db.Content.Root.Groups = []gokeepasslib.Group{root}
	return db, nil
}

func ensureRootGroupExists(db *gokeepasslib.Database, defaultName string) {
	if db.Content == nil {
		db.Content = gokeepasslib.NewContent()
	}
	if db.Content.Meta == nil {
		db.Content.Meta = gokeepasslib.NewMetaData()
	}
	if db.Content.Root == nil {
		db.Content.Root = gokeepasslib.NewRootData()
	}
	if len(db.Content.Root.Groups) == 0 {
		root := gokeepasslib.NewGroup()
		if db.Content.Meta.DatabaseName != "" {
			root.Name = db.Content.Meta.DatabaseName
		} else {
			root.Name = defaultName
		}
		db.Content.Root.Groups = []gokeepasslib.Group{root}
	}
}

func (m *Manager) persistDatabaseLocked(db *gokeepasslib.Database) (fileFingerprint, error) {
	// gokeepasslib Encoder.Encode expects protected entries to be locked on entry
	// (it unlocks, normalizes order, and re-locks during Encode).
	if err := db.LockProtectedEntries(); err != nil {
		return fileFingerprint{}, fmt.Errorf("lock protected entries: %w", err)
	}

	var buf bytes.Buffer
	encErr := gokeepasslib.NewEncoder(&buf).Encode(db)

	// Always unlock db back to plaintext for in-memory consistency!
	unlockErr := db.UnlockProtectedEntries()
	if encErr != nil {
		return fileFingerprint{}, fmt.Errorf("encode kdbx: %w", encErr)
	}
	if unlockErr != nil {
		return fileFingerprint{}, fmt.Errorf("re-unlock protected entries after encode: %w", unlockErr)
	}

	rawBytes := buf.Bytes()
	dir := filepath.Dir(m.cfg.KDBXPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fileFingerprint{}, fmt.Errorf("ensure kdbx parent directory: %w", err)
	}

	perm := os.FileMode(0o600)
	if st, err := os.Stat(m.cfg.KDBXPath); err == nil {
		perm = st.Mode().Perm()
	}

	var randSuffix [6]byte
	_, _ = rand.Read(randSuffix[:])
	tmpPath := fmt.Sprintf("%s.tmp.%s", m.cfg.KDBXPath, hex.EncodeToString(randSuffix[:]))

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return fileFingerprint{}, fmt.Errorf("create temp kdbx file: %w", err)
	}
	if _, err := f.Write(rawBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fileFingerprint{}, fmt.Errorf("write temp kdbx file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fileFingerprint{}, fmt.Errorf("fsync temp kdbx file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fileFingerprint{}, fmt.Errorf("close temp kdbx file: %w", err)
	}

	if err := os.Rename(tmpPath, m.cfg.KDBXPath); err != nil {
		_ = os.Remove(tmpPath)
		return fileFingerprint{}, fmt.Errorf("atomic rename kdbx file: %w", err)
	}

	info, err := os.Stat(m.cfg.KDBXPath)
	if err != nil {
		return fileFingerprint{}, fmt.Errorf("stat persisted kdbx file: %w", err)
	}
	sum := sha256.Sum256(rawBytes)
	return fileFingerprint{
		modTimeUnixNano: info.ModTime().UnixNano(),
		size:            int64(len(rawBytes)),
		sha256Hex:       hex.EncodeToString(sum[:]),
	}, nil
}

func isAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gokeepasslib.ErrInvalidDatabaseOrCredentials) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "wrong password") ||
		strings.Contains(msg, "hmac-sha256") ||
		strings.Contains(msg, "integrity check failed") ||
		strings.Contains(msg, "invalid credentials")
}
