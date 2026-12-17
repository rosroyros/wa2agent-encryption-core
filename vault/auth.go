// Package auth separates owner sessions from read-only agent credentials.
// Random credentials are persisted only as hashes. SQLite also stores the owner
// sign-in settings, assistant connections and their wrapped keys, and lets the
// operator CLI issue a new invite while the vault server is running.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const SessionTTL = 30 * 24 * time.Hour

var ErrInvalidCredential = errors.New("invalid or expired credential")

type Store struct {
	db       *sql.DB
	now      func() time.Time
	reviewer *reviewerConfig
	// pending holds each unused setup ticket's and authorization code's grant
	// secret, by value hash, in memory only. See putPendingSecret.
	pendingMu sync.Mutex
	pending   map[[32]byte]pendingSecret
}

func Open(dataDir string) (*Store, error) {
	if dataDir == "" {
		return nil, errors.New("data directory is required")
	}
	absolute, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve auth directory: %w", err)
	}
	dataDir = absolute
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create auth directory: %w", err)
	}
	path := filepath.Join(dataDir, "auth.db")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("create auth database: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return nil, fmt.Errorf("protect auth database: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", authSQLiteDSN(path))
	if err != nil {
		return nil, fmt.Errorf("open auth database: %w", err)
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS credentials (kind TEXT PRIMARY KEY, hash BLOB NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (hash BLOB PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_config (id INTEGER PRIMARY KEY CHECK(id=1), owner_email TEXT NOT NULL, portal_url TEXT NOT NULL, request_after INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS login_links (hash BLOB PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS connect_codes (
 id INTEGER PRIMARY KEY CHECK(id=1), hash BLOB NOT NULL, salt BLOB NOT NULL,
 issued INTEGER NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS connect_code_issues (issued INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS connect_code_failures (tried INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS connect_code_failure_time ON connect_code_failures(tried);
CREATE TABLE IF NOT EXISTS seal_key (id INTEGER PRIMARY KEY CHECK(id=1), public_key TEXT NOT NULL, enrolled_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS link_tokens (hash BLOB PRIMARY KEY, chat_jid TEXT NOT NULL, agent_hash BLOB NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS key_links (id INTEGER PRIMARY KEY CHECK(id=1), hash BLOB NOT NULL, agent_hash BLOB NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_grant (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 wrapped BLOB,
 client_id TEXT NOT NULL DEFAULT '',
 redirect_uri TEXT NOT NULL DEFAULT '',
 name TEXT NOT NULL DEFAULT 'Assistant',
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','pending')),
 created INTEGER NOT NULL DEFAULT 0,
 approved_at INTEGER,
 last_used INTEGER NOT NULL DEFAULT 0,
 pending_pub BLOB,
 pending_priv BLOB,
 sealed_key BLOB
);
CREATE TABLE IF NOT EXISTS oauth_codes (hash BLOB PRIMARY KEY, challenge TEXT NOT NULL, redirect TEXT NOT NULL, client TEXT NOT NULL, expires INTEGER NOT NULL, grant_id INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS oauth_setups (id_hash BLOB PRIMARY KEY, binding BLOB NOT NULL, expires INTEGER NOT NULL, grant_id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS oauth_tokens (hash BLOB PRIMARY KEY, kind TEXT NOT NULL, expires INTEGER NOT NULL, used_at INTEGER NOT NULL DEFAULT 0, grant_id INTEGER NOT NULL DEFAULT 1);`)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize auth database: %w", err)
	}
	if err := migrateOAuthSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate assistant connections: %w", err)
	}
	if err := migrateSessionScopes(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate session scopes: %w", err)
	}
	if err := migrateTokenParent(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate assistant tokens: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		db.Close()
		return nil, fmt.Errorf("protect auth database: %w", err)
	}
	return &Store{db: db, now: time.Now}, nil
}

// migrateTokenParent records which refresh token issued each token, so a
// retried refresh can end the pair the first use issued.
func migrateTokenParent(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('oauth_tokens') WHERE name='parent'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		_, err := db.Exec(`ALTER TABLE oauth_tokens ADD COLUMN parent BLOB`)
		return err
	}
	return nil
}

// authSQLiteDSN turns on secure_delete for every pooled connection, so deleted
// rows (for example an ended connection's wrapped key) are zeroed in the main
// database file. Older copies can remain in the WAL until a checkpoint
// truncates it or later writes overwrite them.
func authSQLiteDSN(path string) string {
	return (&url.URL{Scheme: "file", Path: path}).String() + "?_pragma=busy_timeout(5000)&_pragma=secure_delete(ON)"
}

// migrateOAuthSchema upgrades the original single assistant connection without
// changing its wrapped key, authorization codes, or tokens. The table rebuild
// and grant ID additions commit together.
func migrateOAuthSchema(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(oauth_grant)`)
	if err != nil {
		return err
	}
	current := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		if name == "state" {
			current = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if current {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statements := []string{
		`ALTER TABLE oauth_grant RENAME TO oauth_grant_single`,
		`CREATE TABLE oauth_grant (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 wrapped BLOB,
 client_id TEXT NOT NULL DEFAULT '',
 redirect_uri TEXT NOT NULL DEFAULT '',
 name TEXT NOT NULL DEFAULT 'Assistant',
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','pending')),
 created INTEGER NOT NULL DEFAULT 0,
 approved_at INTEGER,
 last_used INTEGER NOT NULL DEFAULT 0,
 pending_pub BLOB,
 pending_priv BLOB,
 sealed_key BLOB
)`,
		`INSERT INTO oauth_grant(id,wrapped,name,state,created,approved_at,last_used)
 SELECT id,wrapped,'Assistant','active',created,created,created FROM oauth_grant_single`,
		`DROP TABLE oauth_grant_single`,
		`ALTER TABLE oauth_codes ADD COLUMN grant_id INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE oauth_tokens ADD COLUMN grant_id INTEGER NOT NULL DEFAULT 1`,
	}
	for _, statement := range statements {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.db.Close() }

func newToken() (string, []byte, error) {
	var bytes [32]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(bytes[:])
	hash := sha256.Sum256([]byte(token))
	return token, hash[:], nil
}

func tokenHash(token string) ([]byte, bool) {
	if len(token) != 43 {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return nil, false
	}
	hash := sha256.Sum256([]byte(token))
	return hash[:], true
}

func (s *Store) IssueInvite(ctx context.Context, ttl time.Duration) (string, error) {
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return "", errors.New("invite lifetime must be between zero and seven days")
	}
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO credentials(kind,hash,expires) SELECT 'invite',?,? WHERE NOT EXISTS(SELECT 1 FROM login_config)
ON CONFLICT(kind) DO UPDATE SET hash=excluded.hash,expires=excluded.expires`, hash, s.now().Add(ttl).Unix())
	if err != nil {
		return "", fmt.Errorf("save invite: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil {
		return "", err
	} else if count == 0 {
		return "", errors.New("email verification is configured; request a sign-in email instead")
	}
	return token, nil
}

func (s *Store) Logout(ctx context.Context, token string) error {
	hash, ok := tokenHash(token)
	if !ok {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE hash IN (?,?)`, hash, connectTokenHash(hash))
	return err
}

func (s *Store) RotateAgent(ctx context.Context) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO credentials(kind,hash,expires) VALUES('agent',?,0)
ON CONFLICT(kind) DO UPDATE SET hash=excluded.hash`, hash)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) CheckAgent(ctx context.Context, token string) (bool, error) {
	hash, ok := tokenHash(token)
	if !ok {
		return false, nil
	}
	var expected []byte
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM credentials WHERE kind='agent'`).Scan(&expected)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(expected, hash) == 1, nil
}

func (s *Store) RevokeAgent(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM credentials WHERE kind='agent'`)
	return err
}

func (s *Store) AgentConfigured(ctx context.Context) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM credentials WHERE kind='agent')`).Scan(&exists)
	return exists, err
}

func (s *Store) RevokeAll(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE kind != 'login_request'`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM connect_codes`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_links`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM link_tokens`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM key_links`); err != nil {
		return err
	}
	if err := clearOAuth(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.dropAllPending()
	return nil
}
