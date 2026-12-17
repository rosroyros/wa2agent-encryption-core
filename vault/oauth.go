package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// OAuth lets an assistant read through a sign-in grant instead of the fixed
// agent credential. The owner hands the vault the private key when approving,
// so the assistant can read without a local decrypt script. Setup tickets and
// authorization codes travel in URLs, so they carry no key material: while one
// is unused, the vault keeps its grant secret in memory only, never on disk.
// Tokens carry the grant secret; the vault stores only their hashes.
const (
	OAuthCodeTTL    = 10 * time.Minute
	OAuthAccessTTL  = time.Hour
	OAuthRefreshTTL = 365 * 24 * time.Hour
	OAuthPendingTTL = 7 * 24 * time.Hour
	OAuthGrantCap   = 5
	// OAuthRefreshGrace lets a client retry a refresh whose reply it lost
	// (a timeout or dropped connection) without ending the connection.
	OAuthRefreshGrace = 2 * time.Minute
)

// ErrSealKeyMismatch means the approved private key is not the vault's
// current key (for example, it was replaced during approval).
var (
	ErrSealKeyMismatch      = errors.New("key does not match the enrolled key")
	ErrOAuthGrantLimit      = errors.New("assistant connection limit reached")
	ErrOAuthGrant           = errors.New("assistant connection not found")
	ErrOAuthAlreadyApproved = errors.New("assistant connection already approved")
	ErrOAuthLastGrant       = errors.New("last active assistant needs confirmation")
)

const (
	oauthCodePrefix  = "wa2c_"
	oauthSetupPrefix = "wa2d_"
	oauthTokenPrefix = "wa2o_"
	oauthWrapAAD     = "wa2agent-oauth-v1"
)

// OAuthRoute is the public routing tag a vault puts in its codes and tokens,
// so the shared portal can forward each request to the right vault without a
// lookup table. It is derived from the vault origin and reveals nothing else.
func OAuthRoute(origin string) string {
	sum := sha256.Sum256([]byte("wa2agent-route\x00" + strings.TrimSuffix(origin, "/")))
	return hex.EncodeToString(sum[:8])
}

// OAuthTokenRoute returns the routing tag of a code or token, or "".
func OAuthTokenRoute(value string) string {
	for _, prefix := range []string{oauthCodePrefix, oauthTokenPrefix} {
		if rest, ok := strings.CutPrefix(value, prefix); ok && len(rest) > 17 && rest[16] == '_' {
			if _, err := hex.DecodeString(rest[:16]); err == nil {
				return rest[:16]
			}
		}
	}
	return ""
}

// IsOAuthToken reports whether a bearer value has the access token shape.
func IsOAuthToken(value string) bool {
	return strings.HasPrefix(value, oauthTokenPrefix)
}

// OAuthApproval is what the owner approved on the consent page.
type OAuthApproval struct {
	Route         string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	State         string
	Resource      string
	SetupID       string
	SetupSession  string
	PrivateKey    []byte
	// PublicKey is PrivateKey's public half. It must equal the enrolled seal
	// key at commit time, so a key replaced meanwhile cannot get a grant.
	PublicKey string
}

// OAuthTokens is a token response. Unlike setup tickets and authorization
// codes, both tokens carry the grant secret.
type OAuthTokens struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
}

// OAuthGrant is the non-secret owner view of one assistant connection.
type OAuthGrant struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used"`
	Approved bool   `json:"approved"`
}

// OAuthAccess is the result of authenticating one assistant request. Pending
// connections are authenticated without receiving a vault key.
type OAuthAccess struct {
	Key      []byte
	GrantID  int64
	Name     string
	Pending  bool
	Approved bool
}

func oauthValue(prefix, route string, id, secret []byte) string {
	return prefix + route + "_" + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, id...), secret...))
}

// parseOAuthValue checks the shape and returns the value's hash and second
// 32-byte payload: a code key for tickets/codes, or the grant secret for tokens.
func parseOAuthValue(prefix, value string) ([]byte, []byte, bool) {
	rest, ok := strings.CutPrefix(value, prefix)
	if !ok || len(rest) != 17+86 || rest[16] != '_' {
		return nil, nil, false
	}
	if _, err := hex.DecodeString(rest[:16]); err != nil {
		return nil, nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(rest[17:])
	if err != nil || len(raw) != 64 {
		return nil, nil, false
	}
	hash := sha256.Sum256([]byte(value))
	return hash[:], raw[32:], true
}

func newOAuthValue(prefix, route string, secret []byte) (string, []byte, error) {
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return "", nil, err
	}
	value := oauthValue(prefix, route, id, secret)
	hash := sha256.Sum256([]byte(value))
	return value, hash[:], nil
}

func newOAuthCodeValue(prefix, route string) (string, []byte, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", nil, err
	}
	return newOAuthValue(prefix, route, random)
}

type pendingSecret struct {
	secret  []byte
	expires int64
}

// putPendingSecret keeps a copy of an unused ticket's or code's grant secret in
// memory until it is used or expires. A restart forgets it, which ends that
// connection attempt: the user presses Allow again. An entry whose row was
// never committed or was deleted is never read, and is pruned at expiry.
func (s *Store) putPendingSecret(hash, secret []byte, expires int64) {
	var key [32]byte
	copy(key[:], hash)
	now := s.now().Unix()
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if s.pending == nil {
		s.pending = make(map[[32]byte]pendingSecret)
	}
	s.prunePendingLocked(now)
	s.pending[key] = pendingSecret{secret: append([]byte(nil), secret...), expires: expires}
}

// prunePendingLocked forgets expired secrets. The caller holds pendingMu.
func (s *Store) prunePendingLocked(now int64) {
	for k, p := range s.pending {
		if p.expires <= now {
			clear(p.secret)
			delete(s.pending, k)
		}
	}
}

// keepOnlyPending forgets every secret whose ticket or code row is gone, for
// example a ticket replaced by a retried Allow or a disconnected assistant.
// live holds the hashes still in oauth_codes.
func (s *Store) keepOnlyPending(live map[[32]byte]bool) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	for k, p := range s.pending {
		if !live[k] {
			clear(p.secret)
			delete(s.pending, k)
		}
	}
}

// dropAllPending forgets every in-memory grant secret, after all assistant
// access ends (revocation or a new vault key).
func (s *Store) dropAllPending() {
	s.keepOnlyPending(nil)
}

// takePendingSecret removes and returns the secret for a consumed ticket or
// code, or nil if this process does not hold it.
func (s *Store) takePendingSecret(hash []byte) []byte {
	var key [32]byte
	copy(key[:], hash)
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	now := s.now().Unix()
	p, ok := s.pending[key]
	delete(s.pending, key)
	s.prunePendingLocked(now)
	if !ok || p.expires <= now {
		clear(p.secret)
		return nil
	}
	return p.secret
}

func oauthAEAD(secret []byte) (cipher.AEAD, error) {
	if len(secret) != 32 {
		return nil, errors.New("grant secret must contain 32 bytes")
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func wrapOAuthKey(secret, key []byte) ([]byte, error) {
	gcm, err := oauthAEAD(secret)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, key, []byte(oauthWrapAAD)), nil
}

func unwrapOAuthKey(secret, wrapped []byte) ([]byte, error) {
	gcm, err := oauthAEAD(secret)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrInvalidCredential
	}
	key, err := gcm.Open(nil, wrapped[:gcm.NonceSize()], wrapped[gcm.NonceSize():], []byte(oauthWrapAAD))
	if err != nil || len(key) != 32 {
		return nil, ErrInvalidCredential
	}
	return key, nil
}

// pkceS256 is the RFC 7636 S256 transform.
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ValidPKCEValue accepts RFC 7636 verifiers and S256 challenges (43-128
// unreserved characters).
func ValidPKCEValue(value string) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	return strings.Trim(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~") == ""
}

func clearOAuth(ctx context.Context, tx *sql.Tx) error {
	for _, statement := range []string{`DELETE FROM oauth_tokens`, `DELETE FROM oauth_codes`, `DELETE FROM oauth_grant`} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func deleteOAuthGrant(ctx context.Context, tx *sql.Tx, id int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_tokens WHERE grant_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_codes WHERE grant_id=?`, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM oauth_grant WHERE id=?`, id)
	return err
}

// cleanupOAuthGrants removes expired credentials and grants which no longer
// have a usable refresh token. A fresh, unexchanged code keeps its grant alive.
func cleanupOAuthGrants(ctx context.Context, tx *sql.Tx, now int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_setups WHERE expires<=?`, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_codes WHERE expires<=?`, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_tokens WHERE expires<=?`, now); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT g.id FROM oauth_grant g
 WHERE (g.state='pending' AND g.approved_at IS NULL AND g.created<=?)
 OR (NOT EXISTS(SELECT 1 FROM oauth_codes c WHERE c.grant_id=g.id AND c.expires>?)
     AND NOT EXISTS(SELECT 1 FROM oauth_tokens t WHERE t.grant_id=g.id AND t.kind='refresh' AND t.expires>? AND (t.used_at=0 OR ?-t.used_at<?)))`,
		now-int64(OAuthPendingTTL.Seconds()), now, now, now, int64(OAuthRefreshGrace.Seconds()))
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := deleteOAuthGrant(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

// ApproveOAuth creates an independent assistant connection and returns its
// one-use authorization code. An empty private key creates a pending grant
// for owner approval in an ordinary vault.
func (s *Store) ApproveOAuth(ctx context.Context, a OAuthApproval) (string, error) {
	code, _, err := s.createOAuthGrant(ctx, a, false)
	return code, err
}

// BeginOAuth creates the grant at Allow. Its one-use ticket can finish setup
// for an hour, and cannot be exchanged for tokens at the OAuth endpoint.
// Reusing the same browser attempt replaces its unused ticket with a fresh one
// and returns created=false.
func (s *Store) BeginOAuth(ctx context.Context, a OAuthApproval) (ticket string, created bool, err error) {
	return s.createOAuthGrant(ctx, a, true)
}

func (s *Store) createOAuthGrant(ctx context.Context, a OAuthApproval, setup bool) (string, bool, error) {
	if (len(a.PrivateKey) != 0 && len(a.PrivateKey) != 32) || a.Route == "" || a.ClientID == "" || a.RedirectURI == "" || !ValidPKCEValue(a.CodeChallenge) {
		return "", false, errors.New("incomplete approval")
	}
	secret := make([]byte, 32)
	var setupID, binding, ticketHash []byte
	var ticket string
	if setup {
		id, err := base64.RawURLEncoding.Strict().DecodeString(a.SetupID)
		session, ok := tokenHash(a.SetupSession)
		if err != nil || len(id) != 32 || !ok {
			return "", false, ErrInvalidCredential
		}
		setupID, _ = tokenHash(a.SetupID)
		request, err := json.Marshal([]string{
			a.Route, a.ClientID, a.RedirectURI, a.CodeChallenge, a.State, a.Resource,
			a.PublicKey, base64.RawURLEncoding.EncodeToString(session),
		})
		if err != nil {
			return "", false, err
		}
		fingerprint := sha256.Sum256(request)
		binding = fingerprint[:]
		// The browser's high-entropy identifier and session bind the grant
		// secret to one attempt, so a retry re-derives it, even after a
		// restart. Each returned ticket is fresh random bytes.
		mac := hmac.New(sha256.New, id)
		mac.Write([]byte("wa2agent-oauth-setup-v1\x00"))
		mac.Write(binding)
		secret = mac.Sum(nil)
		ticket, ticketHash, err = newOAuthCodeValue(oauthSetupPrefix, a.Route)
		if err != nil {
			return "", false, err
		}
	} else if _, err := rand.Read(secret); err != nil {
		return "", false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	now := s.now()
	// Cleanup takes the SQLite writer lock before checking an attempt or
	// grant cap, so concurrent Allow requests cannot create duplicate rows.
	if err := cleanupOAuthGrants(ctx, tx, now.Unix()); err != nil {
		return "", false, err
	}
	var enrolled string
	if err := tx.QueryRowContext(ctx, `SELECT public_key FROM seal_key WHERE id=1`).Scan(&enrolled); errors.Is(err, sql.ErrNoRows) || (err == nil && len(a.PrivateKey) != 0 && enrolled != a.PublicKey) {
		return "", false, ErrSealKeyMismatch
	} else if err != nil {
		return "", false, err
	}
	if s.reviewer != nil && enrolled != s.reviewer.public {
		return "", false, ErrSealKeyMismatch
	}
	if setup {
		var stored []byte
		var grantID, setupExpires int64
		err := tx.QueryRowContext(ctx, `SELECT binding,grant_id,expires FROM oauth_setups WHERE id_hash=?`, setupID).Scan(&stored, &grantID, &setupExpires)
		switch {
		case err == nil:
			if subtle.ConstantTimeCompare(stored, binding) != 1 {
				return "", false, ErrInvalidCredential
			}
			if _, _, _, err := grantMaterial(ctx, tx, grantID, secret); err != nil {
				return "", false, err
			}
			result, err := tx.ExecContext(ctx, `DELETE FROM oauth_codes
 WHERE grant_id=? AND challenge=? AND redirect=? AND client=?`,
				grantID, setupChallenge(a), a.RedirectURI, a.ClientID)
			if err != nil {
				return "", false, err
			}
			deleted, err := result.RowsAffected()
			if err != nil {
				return "", false, err
			}
			if deleted != 1 {
				return "", false, ErrInvalidCredential
			}
			if err := s.saveOAuthCode(ctx, tx, ticketHash, secret, a, setupChallenge(a), grantID, setupExpires); err != nil {
				return "", false, err
			}
			return ticket, false, tx.Commit()
		case !errors.Is(err, sql.ErrNoRows):
			return "", false, err
		}
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_grant`).Scan(&count); err != nil {
		return "", false, err
	}
	if count >= OAuthGrantCap {
		return "", false, ErrOAuthGrantLimit
	}
	name := AssistantName(a.ClientID, a.RedirectURI)
	var result sql.Result
	var pendingPublic []byte
	if len(a.PrivateKey) == 32 && s.reviewer == nil {
		wrapped, err := wrapOAuthKey(secret, a.PrivateKey)
		if err != nil {
			return "", false, err
		}
		result, err = tx.ExecContext(ctx, `INSERT INTO oauth_grant(wrapped,client_id,redirect_uri,name,state,created,approved_at) VALUES(?,?,?,?, 'active',?,?)`, wrapped, a.ClientID, a.RedirectURI, name, now.Unix(), now.Unix())
		if err != nil {
			return "", false, fmt.Errorf("save assistant connection: %w", err)
		}
	} else {
		pending, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", false, err
		}
		wrappedPrivate, err := wrapOAuthKey(secret, pending.Bytes())
		if err != nil {
			return "", false, err
		}
		pendingPublic = pending.PublicKey().Bytes()
		result, err = tx.ExecContext(ctx, `INSERT INTO oauth_grant(client_id,redirect_uri,name,state,created,pending_pub,pending_priv) VALUES(?,?,?,'pending',?,?,?)`, a.ClientID, a.RedirectURI, name, now.Unix(), pendingPublic, wrappedPrivate)
		if err != nil {
			return "", false, fmt.Errorf("save pending assistant connection: %w", err)
		}
	}
	grantID, err := result.LastInsertId()
	if err != nil {
		return "", false, err
	}
	if s.reviewer != nil {
		// Allow approves this connection and seals the existing vault key to
		// the new grant. Its first authenticated request activates it as usual.
		sealed, err := sealGrantKey(pendingPublic, s.reviewer.private.Bytes(), grantID)
		if err != nil {
			return "", false, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE oauth_grant SET approved_at=?,sealed_key=? WHERE id=?`, now.Unix(), sealed, grantID); err != nil {
			return "", false, err
		}
	}
	if setup {
		expires := now.Add(ConnectSessionTTL).Unix()
		if _, err := tx.ExecContext(ctx, `INSERT INTO oauth_setups(id_hash,binding,expires,grant_id) VALUES(?,?,?,?)`, setupID, binding, expires, grantID); err != nil {
			return "", false, fmt.Errorf("save assistant setup: %w", err)
		}
		if err := s.saveOAuthCode(ctx, tx, ticketHash, secret, a, setupChallenge(a), grantID, expires); err != nil {
			return "", false, err
		}
		return ticket, true, tx.Commit()
	}
	code, err := s.issueOAuthCode(ctx, tx, a, secret, grantID, now.Add(OAuthCodeTTL))
	if err != nil {
		return "", false, err
	}
	return code, true, tx.Commit()
}

// setupChallenge binds the hand-off to the client request, including the
// client-provided state that must come back unchanged on the callback.
func setupChallenge(a OAuthApproval) string {
	sum := sha256.Sum256([]byte(a.CodeChallenge + "\x00" + a.State))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *Store) issueOAuthCode(ctx context.Context, tx *sql.Tx, a OAuthApproval, secret []byte, grantID int64, expiry time.Time) (string, error) {
	code, hash, err := newOAuthCodeValue(oauthCodePrefix, a.Route)
	if err != nil {
		return "", err
	}
	return code, s.saveOAuthCode(ctx, tx, hash, secret, a, a.CodeChallenge, grantID, expiry.Unix())
}

func (s *Store) saveOAuthCode(ctx context.Context, tx *sql.Tx, hash, secret []byte, a OAuthApproval, challenge string, grantID, expiry int64) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO oauth_codes(hash,challenge,redirect,client,expires,grant_id) VALUES(?,?,?,?,?,?)`, hash, challenge, a.RedirectURI, a.ClientID, expiry, grantID); err != nil {
		return fmt.Errorf("save authorization code: %w", err)
	}
	s.putPendingSecret(hash, secret, expiry)
	rows, err := tx.QueryContext(ctx, `SELECT hash FROM oauth_codes`)
	if err != nil {
		return err
	}
	defer rows.Close()
	live := map[[32]byte]bool{}
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			return err
		}
		var k [32]byte
		copy(k[:], h)
		live[k] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.keepOnlyPending(live)
	return nil
}

// FinishOAuth replaces the setup ticket with a fresh authorization code for
// the same grant. Deleting the ticket and minting the code commit together.
func (s *Store) FinishOAuth(ctx context.Context, a OAuthApproval, ticket string) (string, error) {
	hash, _, ok := parseOAuthValue(oauthSetupPrefix, ticket)
	if !ok || !strings.HasPrefix(ticket, oauthSetupPrefix+a.Route+"_") || !ValidPKCEValue(a.CodeChallenge) {
		return "", ErrInvalidCredential
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	now := s.now()
	var grantID int64
	err = tx.QueryRowContext(ctx, `DELETE FROM oauth_codes
	 WHERE hash=? AND challenge=? AND redirect=? AND client=? AND expires>? RETURNING grant_id`,
		hash, setupChallenge(a), a.RedirectURI, a.ClientID, now.Unix()).Scan(&grantID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInvalidCredential
	}
	if err != nil {
		return "", err
	}
	secret := s.takePendingSecret(hash)
	if secret == nil {
		// Lost in a restart. Leave the ticket in place, so a retried Allow
		// can replace it and re-derive the secret.
		return "", ErrInvalidCredential
	}
	defer clear(secret)
	if _, _, _, err := grantMaterial(ctx, tx, grantID, secret); err != nil {
		if errors.Is(err, ErrInvalidCredential) {
			if commitErr := tx.Commit(); commitErr != nil {
				return "", commitErr
			}
			return "", ErrInvalidCredential
		}
		return "", err
	}
	code, err := s.issueOAuthCode(ctx, tx, a, secret, grantID, now.Add(OAuthCodeTTL))
	if err != nil {
		return "", err
	}
	return code, tx.Commit()
}

// grantMaterial validates a grant secret. Pending grants prove possession by
// unwrapping their generated private key, even though no vault key exists yet.
func grantMaterial(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, grantID int64, secret []byte) (state string, key, pendingPrivate []byte, err error) {
	var wrapped, pending []byte
	err = q.QueryRowContext(ctx, `SELECT state,wrapped,pending_priv FROM oauth_grant WHERE id=?`, grantID).Scan(&state, &wrapped, &pending)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil, ErrInvalidCredential
	}
	if err != nil {
		return "", nil, nil, err
	}
	if state == "pending" {
		pendingPrivate, err = unwrapOAuthKey(secret, pending)
		return state, nil, pendingPrivate, err
	}
	key, err = unwrapOAuthKey(secret, wrapped)
	return state, key, nil, err
}

func (s *Store) issueOAuthTokens(ctx context.Context, tx *sql.Tx, route string, secret []byte, grantID int64, parent []byte) (OAuthTokens, error) {
	access, accessHash, err := newOAuthValue(oauthTokenPrefix, route, secret)
	if err != nil {
		return OAuthTokens{}, err
	}
	refresh, refreshHash, err := newOAuthValue(oauthTokenPrefix, route, secret)
	if err != nil {
		return OAuthTokens{}, err
	}
	now := s.now()
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_tokens WHERE expires<=?`, now.Unix()); err != nil {
		return OAuthTokens{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oauth_tokens(hash,kind,expires,grant_id,parent) VALUES(?,'access',?,?,?),(?,'refresh',?,?,?)`, accessHash, now.Add(OAuthAccessTTL).Unix(), grantID, parent, refreshHash, now.Add(OAuthRefreshTTL).Unix(), grantID, parent); err != nil {
		return OAuthTokens{}, fmt.Errorf("save assistant tokens: %w", err)
	}
	return OAuthTokens{AccessToken: access, RefreshToken: refresh, ExpiresIn: int(OAuthAccessTTL.Seconds())}, nil
}

// ExchangeOAuthCode consumes a code. Any mismatch consumes it too, so a code
// cannot be retried with guessed verifiers.
func (s *Store) ExchangeOAuthCode(ctx context.Context, code, verifier, redirectURI, clientID string) (OAuthTokens, error) {
	hash, _, ok := parseOAuthValue(oauthCodePrefix, code)
	if !ok || !ValidPKCEValue(verifier) {
		return OAuthTokens{}, ErrInvalidCredential
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OAuthTokens{}, err
	}
	defer tx.Rollback()
	var challenge, redirect, client string
	var expires, grantID int64
	err = tx.QueryRowContext(ctx, `DELETE FROM oauth_codes WHERE hash=? RETURNING challenge,redirect,client,expires,grant_id`, hash).Scan(&challenge, &redirect, &client, &expires, &grantID)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthTokens{}, ErrInvalidCredential
	}
	if err != nil {
		return OAuthTokens{}, err
	}
	valid := expires > s.now().Unix() &&
		subtle.ConstantTimeCompare([]byte(pkceS256(verifier)), []byte(challenge)) == 1 &&
		redirect == redirectURI && client == clientID
	secret := s.takePendingSecret(hash)
	defer clear(secret)
	if valid {
		if secret == nil {
			valid = false
		} else if _, _, _, err := grantMaterial(ctx, tx, grantID, secret); err != nil {
			valid = false
			if !errors.Is(err, ErrInvalidCredential) {
				return OAuthTokens{}, err
			}
		}
	}
	if !valid {
		if err := tx.Commit(); err != nil {
			return OAuthTokens{}, err
		}
		return OAuthTokens{}, ErrInvalidCredential
	}
	tokens, err := s.issueOAuthTokens(ctx, tx, OAuthTokenRoute(code), secret, grantID, nil)
	if err != nil {
		return OAuthTokens{}, err
	}
	return tokens, tx.Commit()
}

// RefreshOAuth rotates a refresh token. Reuse after the grace window ends only
// the connection that owns the stale token.
func (s *Store) RefreshOAuth(ctx context.Context, refresh string) (OAuthTokens, error) {
	hash, secret, ok := parseOAuthValue(oauthTokenPrefix, refresh)
	if !ok {
		return OAuthTokens{}, ErrInvalidCredential
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OAuthTokens{}, err
	}
	defer tx.Rollback()
	var expires, usedAt, grantID int64
	err = tx.QueryRowContext(ctx, `SELECT expires,used_at,grant_id FROM oauth_tokens WHERE hash=? AND kind='refresh'`, hash).Scan(&expires, &usedAt, &grantID)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthTokens{}, ErrInvalidCredential
	}
	if err != nil {
		return OAuthTokens{}, err
	}
	now := s.now().Unix()
	used := usedAt != 0
	if used && now-usedAt >= int64(OAuthRefreshGrace.Seconds()) {
		if err := deleteOAuthGrant(ctx, tx, grantID); err != nil {
			return OAuthTokens{}, err
		}
		if err := tx.Commit(); err != nil {
			return OAuthTokens{}, err
		}
		return OAuthTokens{}, ErrInvalidCredential
	}
	if expires <= now {
		return OAuthTokens{}, ErrInvalidCredential
	}
	if _, _, _, err := grantMaterial(ctx, tx, grantID, secret); err != nil {
		return OAuthTokens{}, err
	}
	if !used {
		if _, err := tx.ExecContext(ctx, `UPDATE oauth_tokens SET used_at=? WHERE hash=?`, now, hash); err != nil {
			return OAuthTokens{}, err
		}
	} else {
		// A retry inside the grace window: end the pair the first use issued,
		// so only one branch of tokens stays valid.
		if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_tokens WHERE parent=?`, hash); err != nil {
			return OAuthTokens{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_grant SET last_used=? WHERE id=?`, now, grantID); err != nil {
		return OAuthTokens{}, err
	}
	tokens, err := s.issueOAuthTokens(ctx, tx, OAuthTokenRoute(refresh), secret, grantID, hash)
	if err != nil {
		return OAuthTokens{}, err
	}
	return tokens, tx.Commit()
}

func grantSealAAD(id int64) string { return "oauth-grant-key:" + strconv.FormatInt(id, 10) }

// sealGrantKey uses the connector's existing X25519/HKDF/AES-GCM wire format.
func sealGrantKey(publicRaw, key []byte, grantID int64) ([]byte, error) {
	public, err := ecdh.X25519().NewPublicKey(publicRaw)
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephemeral.ECDH(public)
	if err != nil {
		return nil, err
	}
	ephemeralPublic := ephemeral.PublicKey().Bytes()
	derived, err := hkdf.Key(sha256.New, shared, ephemeralPublic, "wa2agent-e2e-v0", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := append(append(ephemeralPublic, nonce...), gcm.Seal(nil, nonce, key, []byte(grantSealAAD(grantID)))...)
	return []byte(base64.RawURLEncoding.EncodeToString(sealed)), nil
}

func openGrantKey(privateRaw, sealed []byte, grantID int64) ([]byte, error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(string(sealed))
	if err != nil || len(data) < 32+12+16 {
		return nil, ErrInvalidCredential
	}
	private, err := ecdh.X25519().NewPrivateKey(privateRaw)
	if err != nil {
		return nil, ErrInvalidCredential
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(data[:32])
	if err != nil {
		return nil, ErrInvalidCredential
	}
	shared, err := private.ECDH(ephemeral)
	if err != nil {
		return nil, ErrInvalidCredential
	}
	derived, err := hkdf.Key(sha256.New, shared, data[:32], "wa2agent-e2e-v0", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, data[32:44], data[44:], []byte(grantSealAAD(grantID)))
	if err != nil || len(plain) != 32 {
		return nil, ErrInvalidCredential
	}
	return plain, nil
}

func copyApprovedPending(ctx context.Context, tx *sql.Tx, key []byte) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,pending_pub FROM oauth_grant WHERE state='pending' AND sealed_key IS NULL`)
	if err != nil {
		return err
	}
	type target struct {
		id     int64
		public []byte
	}
	var targets []target
	for rows.Next() {
		var next target
		if err := rows.Scan(&next.id, &next.public); err != nil {
			rows.Close()
			return err
		}
		targets = append(targets, next)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, target := range targets {
		sealed, err := sealGrantKey(target.public, key, target.id)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE oauth_grant SET sealed_key=? WHERE id=? AND state='pending' AND approved_at IS NOT NULL AND sealed_key IS NULL`, sealed, target.id); err != nil {
			return err
		}
	}
	return nil
}

func clearBadGrantSeal(ctx context.Context, tx *sql.Tx, grantID int64) error {
	result, err := tx.ExecContext(ctx, `UPDATE oauth_grant SET sealed_key=NULL WHERE id=? AND state='pending' AND sealed_key IS NOT NULL`, grantID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrInvalidCredential
	}
	return nil
}

// OAuthAccess authenticates an access token, copies an active key only to
// approved pending grants, and activates this pending grant at most once.
func (s *Store) OAuthAccess(ctx context.Context, access string) (OAuthAccess, error) {
	hash, secret, ok := parseOAuthValue(oauthTokenPrefix, access)
	if !ok {
		return OAuthAccess{}, ErrInvalidCredential
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OAuthAccess{}, err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	if err := cleanupOAuthGrants(ctx, tx, now); err != nil {
		return OAuthAccess{}, err
	}
	var grantID int64
	var name, state string
	var approvedAt sql.NullInt64
	var sealed []byte
	var sealedPresent bool
	err = tx.QueryRowContext(ctx, `SELECT g.id,g.name,g.state,g.approved_at,g.sealed_key,g.sealed_key IS NOT NULL FROM oauth_tokens t JOIN oauth_grant g ON g.id=t.grant_id WHERE t.hash=? AND t.kind='access' AND t.expires>?`, hash, now).Scan(&grantID, &name, &state, &approvedAt, &sealed, &sealedPresent)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthAccess{}, ErrInvalidCredential
	}
	if err != nil {
		return OAuthAccess{}, err
	}
	state, key, pendingPrivate, err := grantMaterial(ctx, tx, grantID, secret)
	if err != nil {
		return OAuthAccess{}, err
	}
	if state == "pending" && sealedPresent {
		candidate, openErr := openGrantKey(pendingPrivate, sealed, grantID)
		badSeal := openErr != nil
		if !badSeal {
			private, privateErr := ecdh.X25519().NewPrivateKey(candidate)
			badSeal = privateErr != nil
			if !badSeal {
				public := base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
				var enrolled string
				if err := tx.QueryRowContext(ctx, `SELECT public_key FROM seal_key WHERE id=1`).Scan(&enrolled); err != nil {
					return OAuthAccess{}, err
				}
				badSeal = subtle.ConstantTimeCompare([]byte(public), []byte(enrolled)) != 1
			}
		}
		if badSeal {
			if err := clearBadGrantSeal(ctx, tx, grantID); err != nil {
				return OAuthAccess{}, err
			}
			key = nil
		} else {
			wrapped, err := wrapOAuthKey(secret, candidate)
			if err != nil {
				return OAuthAccess{}, err
			}
			result, err := tx.ExecContext(ctx, `UPDATE oauth_grant SET wrapped=?,state='active',last_used=?,pending_pub=NULL,pending_priv=NULL,sealed_key=NULL WHERE id=? AND state='pending' AND approved_at IS NOT NULL`, wrapped, now, grantID)
			if err != nil {
				return OAuthAccess{}, err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return OAuthAccess{}, err
			}
			if changed == 1 {
				key = candidate
				state = "active"
			} else {
				key = nil
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE oauth_grant SET last_used=? WHERE id=?`, now, grantID); err != nil {
		return OAuthAccess{}, err
	}
	result := OAuthAccess{GrantID: grantID, Name: name, Pending: state == "pending", Approved: approvedAt.Valid}
	if state == "active" {
		result.Key = key
		if err := copyApprovedPending(ctx, tx, key); err != nil {
			return OAuthAccess{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return OAuthAccess{}, err
	}
	return result, nil
}

// OAuthAccessKey keeps the active-only helper used by non-HTTP callers.
func (s *Store) OAuthAccessKey(ctx context.Context, access string) ([]byte, error) {
	result, err := s.OAuthAccess(ctx, access)
	if err != nil {
		return nil, err
	}
	if result.Pending {
		return nil, ErrInvalidCredential
	}
	return result.Key, nil
}

// OAuthGrantIdentity identifies the grant across token refreshes.
func OAuthGrantIdentity(access string) ([32]byte, error) {
	_, secret, ok := parseOAuthValue(oauthTokenPrefix, access)
	if !ok {
		return [32]byte{}, ErrInvalidCredential
	}
	return sha256.Sum256(append([]byte("oauth-grant:"), secret...)), nil
}

// OAuthGrants returns owner-safe metadata after normal grant cleanup.
func (s *Store) OAuthGrants(ctx context.Context) ([]OAuthGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := cleanupOAuthGrants(ctx, tx, s.now().Unix()); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,name,state,created,last_used,approved_at FROM oauth_grant ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var grants []OAuthGrant
	for rows.Next() {
		var grant OAuthGrant
		var approved sql.NullInt64
		if err := rows.Scan(&grant.ID, &grant.Name, &grant.State, &grant.Created, &grant.LastUsed, &approved); err != nil {
			rows.Close()
			return nil, err
		}
		grant.Approved = approved.Valid || grant.State == "active"
		grants = append(grants, grant)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if grants == nil {
		grants = []OAuthGrant{}
	}
	return grants, nil
}

func (s *Store) OAuthGrantPendingKey(ctx context.Context, id int64) (string, error) {
	var public []byte
	err := s.db.QueryRowContext(ctx, `SELECT pending_pub FROM oauth_grant WHERE id=? AND state='pending'`, id).Scan(&public)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrOAuthGrant
	}
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(public), nil
}

// ApproveOAuthGrant marks a pending connection approved. A browser-sealed key
// is accepted only when its claimed public half is the enrolled key.
func (s *Store) ApproveOAuthGrant(ctx context.Context, id int64, sealedKey, publicKey string) error {
	if (sealedKey == "") != (publicKey == "") {
		return ErrSealKeyMismatch
	}
	if sealedKey != "" {
		data, err := base64.RawURLEncoding.Strict().DecodeString(sealedKey)
		if err != nil || len(data) < 32+12+16 {
			return ErrSealKeyMismatch
		}
		var enrolled string
		if err := s.db.QueryRowContext(ctx, `SELECT public_key FROM seal_key WHERE id=1`).Scan(&enrolled); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(publicKey), []byte(enrolled)) != 1 {
			return ErrSealKeyMismatch
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	result, err := tx.ExecContext(ctx, `UPDATE oauth_grant SET approved_at=?,sealed_key=CASE WHEN ?='' THEN NULL ELSE ? END WHERE id=? AND state='pending' AND approved_at IS NULL AND sealed_key IS NULL AND created>?`, now, sealedKey, []byte(sealedKey), id, now-int64(OAuthPendingTTL.Seconds()))
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil {
		return err
	} else if count != 1 {
		var state string
		var approved sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT state,approved_at FROM oauth_grant WHERE id=?`, id).Scan(&state, &approved)
		if err == nil && (state == "active" || approved.Valid) {
			return ErrOAuthAlreadyApproved
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return ErrOAuthGrant
	}
	return tx.Commit()
}

func (s *Store) removeOAuthGrant(ctx context.Context, id int64, state string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM oauth_grant WHERE id=? AND (?='' OR state=?))`, id, state, state).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrOAuthGrant
	}
	if err := deleteOAuthGrant(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RevokeOAuthGrant(ctx context.Context, id int64) error {
	return s.removeOAuthGrant(ctx, id, "")
}

func (s *Store) RejectOAuthGrant(ctx context.Context, id int64) error {
	return s.removeOAuthGrant(ctx, id, "pending")
}

// DisconnectOAuthGrant removes one active connection. The last active
// connection needs an explicit confirmation checked in the same transaction,
// so two browser tabs cannot both bypass the warning.
func (s *Store) DisconnectOAuthGrant(ctx context.Context, id int64, confirmLast bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM oauth_grant WHERE id=? AND state='active')`, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrOAuthGrant
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_grant WHERE state='active'`).Scan(&active); err != nil {
		return err
	}
	if active == 1 && !confirmLast {
		return ErrOAuthLastGrant
	}
	if err := deleteOAuthGrant(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// Hosted callbacks are trusted only at these addresses.
const (
	chatGPTStableRedirect   = "https://chatgpt.com/connector_platform_oauth_redirect"
	chatGPTCallbackRedirect = "https://chatgpt.com/connector/oauth/"
	claudeRedirect          = "https://claude.ai/api/mcp/auth_callback"
)

// HostedAssistant identifies trusted hosted callbacks, never a client_name.
// Claude uses one exact URI; ChatGPT's existing callback rules stay unchanged.
func HostedAssistant(raw string) (string, bool) {
	if raw == claudeRedirect {
		return "Claude", true
	}
	if raw == chatGPTStableRedirect {
		return "ChatGPT", true
	}
	if id, ok := strings.CutPrefix(raw, chatGPTCallbackRedirect); ok {
		if len(id) > 0 && len(id) <= 128 && strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == "" {
			return "ChatGPT", true
		}
	}
	return "", false
}

// IsChatGPTRedirect identifies the trusted ChatGPT callbacks.
func IsChatGPTRedirect(raw string) bool {
	name, _ := HostedAssistant(raw)
	return name == "ChatGPT"
}

// ValidAssistantRedirect accepts hosted assistants and native HTTP loopback callbacks
// in production (RFC 8252 §7.3). localhost is needed by Claude Code and Gemini
// CLI. The development argument no longer changes the redirect policy.
func ValidAssistantRedirect(raw string, _ bool) bool {
	if _, hosted := HostedAssistant(raw); hosted {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || strings.Contains(raw, "#") || !strings.HasPrefix(u.Path, "/") {
		return false
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return false
	}
	if host == "::1" {
		host = "[::1]"
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && n > 0 && n <= 65535 && u.Host == host+":"+port
	}
	// A portless registration (e.g. Codex) also permits an ephemeral port at
	// authorization time. An empty explicit port is malformed.
	return u.Host == host
}

const localOAuthClientPrefix = "wa2agent-local-"

// MaxOAuthClientID keeps encoded metadata and emailed approval links bounded.
const MaxOAuthClientID = 2048

type localOAuthClient struct {
	Redirects []string `json:"redirect_uris"`
	Name      string   `json:"client_name"`
}

// SanitizeAssistantName keeps a short, single-line label for untrusted public
// registration metadata. It is still escaped by each output renderer.
func SanitizeAssistantName(name string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsLetter(r), unicode.IsNumber(r), strings.ContainsRune(" .,_+-()/", r):
			return r
		default:
			return -1
		}
	}, name)
	runes := []rune(strings.Join(strings.Fields(name), " "))
	if len(runes) > 60 {
		runes = runes[:60]
	}
	return strings.TrimSpace(string(runes))
}

// NewLocalOAuthClient makes stateless public registration metadata the client
// ID itself. Changing a redirect or name makes a different client ID. These
// are self-asserted public clients, not authenticated app identities; anyone
// can register. No secret, token, or key is carried in this metadata.
func NewLocalOAuthClient(redirects []string, name string) (string, error) {
	if len(redirects) == 0 || len(redirects) > 10 {
		return "", errors.New("invalid redirect list")
	}
	for _, redirect := range redirects {
		if !ValidAssistantRedirect(redirect, false) {
			return "", errors.New("invalid redirect")
		}
	}
	body, err := json.Marshal(localOAuthClient{redirects, SanitizeAssistantName(name)})
	if err != nil {
		return "", err
	}
	id := localOAuthClientPrefix + base64.RawURLEncoding.EncodeToString(body)
	if len(id) > MaxOAuthClientID {
		return "", errors.New("client metadata too long")
	}
	return id, nil
}

func readLocalOAuthClient(id string) (localOAuthClient, bool) {
	var client localOAuthClient
	if len(id) > MaxOAuthClientID || !strings.HasPrefix(id, localOAuthClientPrefix) {
		return client, false
	}
	body, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(id, localOAuthClientPrefix))
	if err != nil || json.Unmarshal(body, &client) != nil {
		return client, false
	}
	// Only the canonical registration encoding is a client ID.
	canonical, err := NewLocalOAuthClient(client.Redirects, client.Name)
	return client, err == nil && canonical == id
}

// ValidAssistantClientRedirect binds native authorization to its registration.
// RFC 8252 permits a different port, while host, path and query match exactly.
// Existing ChatGPT client IDs and callback rules are unchanged. Code exchange
// separately requires the exact redirect and client used at authorization.
func ValidAssistantClientRedirect(clientID, raw string, development bool) bool {
	if clientID == "" || len(clientID) > MaxOAuthClientID || !ValidAssistantRedirect(raw, development) {
		return false
	}
	if _, hosted := HostedAssistant(raw); hosted {
		return true
	}
	client, ok := readLocalOAuthClient(clientID)
	if !ok {
		return false
	}
	target, _ := url.Parse(raw)
	for _, registered := range client.Redirects {
		u, _ := url.Parse(registered) // validated by readLocalOAuthClient
		if u.Scheme == target.Scheme && u.Hostname() == target.Hostname() {
			u.Host = target.Host // Only the port may vary.
			if u.String() == target.String() {
				return true
			}
		}
	}
	return false
}

// AssistantName uses the callback, never the claimed client_name, to select
// hosted assistant copy. Local registrations carry only a display label.
func AssistantName(clientID, redirect string) string {
	if name, hosted := HostedAssistant(redirect); hosted {
		return name
	}
	if client, ok := readLocalOAuthClient(clientID); ok && client.Name != "" {
		return client.Name
	}
	return "a local AI agent"
}

// LoginRequestKey is the stored hash of the portal's dispatch credential.
// The portal holds the credential, so it can compute the same value; the
// vault uses it to sign the approval return hop without holding the secret.
func (s *Store) LoginRequestKey(ctx context.Context) ([]byte, error) {
	var hash []byte
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM credentials WHERE kind='login_request'`).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalidCredential
	}
	return hash, err
}

// ApprovalProof signs the approval return hop for the portal: route, the
// assistant callback and an expiry, keyed by LoginRequestKey.
func ApprovalProof(key []byte, route, to string, expires int64) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "wa2agent-approval-v1\n%s\n%s\n%d", route, to, expires)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// CheckApprovalProof is the portal side: credential is the plain dispatch
// credential from its registry.
func CheckApprovalProof(credential, route, to, proof string, expires, now int64) bool {
	if expires < now || expires > now+600 {
		return false
	}
	key := sha256.Sum256([]byte(credential))
	return hmac.Equal([]byte(ApprovalProof(key[:], route, to, expires)), []byte(proof))
}
