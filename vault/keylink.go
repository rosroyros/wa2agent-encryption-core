package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// KeyLinkTTL bounds how long an agent's key link can replace the seal key.
const KeyLinkTTL = 30 * time.Minute

// IssueKeyLink lets the current agent credential replace a lost seal key
// without the owner. The single-use token is bound to that credential, so
// rotating or revoking it also voids the link. A new link replaces an unused
// one.
func (s *Store) IssueKeyLink(ctx context.Context, agentCredential string) (string, time.Time, error) {
	agentHash, ok := tokenHash(agentCredential)
	if !ok {
		return "", time.Time{}, ErrInvalidCredential
	}
	token, hash, err := newToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := s.now().Add(KeyLinkTTL)
	result, err := s.db.ExecContext(ctx, `INSERT INTO key_links(id,hash,agent_hash,expires)
SELECT 1,?,hash,? FROM credentials WHERE kind='agent' AND hash=?
ON CONFLICT(id) DO UPDATE SET hash=excluded.hash,agent_hash=excluded.agent_hash,expires=excluded.expires`, hash, expires.Unix(), agentHash)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("save key link: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil {
		return "", time.Time{}, err
	} else if count != 1 {
		return "", time.Time{}, ErrInvalidCredential
	}
	return token, expires, nil
}

// ReplaceSealKey consumes an unexpired key link whose agent credential is
// still current, and stores the public key in one transaction. It reports
// whether an earlier, different key was replaced. An invalid key leaves the
// link usable.
func (s *Store) ReplaceSealKey(ctx context.Context, token, publicKey string) (bool, error) {
	if err := ValidateSealKey(publicKey); err != nil {
		return false, err
	}
	hash, ok := tokenHash(token)
	if !ok {
		return false, ErrInvalidCredential
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var issuedTo, current []byte
	err = tx.QueryRowContext(ctx, `SELECT k.agent_hash,c.hash FROM key_links k
LEFT JOIN credentials c ON c.kind='agent' WHERE k.hash=? AND k.expires>?`, hash, s.now().Unix()).Scan(&issuedTo, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrInvalidCredential
	}
	if err != nil {
		return false, err
	}
	if current == nil || subtle.ConstantTimeCompare(issuedTo, current) != 1 {
		return false, ErrInvalidCredential
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM key_links WHERE id=1 AND hash=?`, hash)
	if err != nil {
		return false, err
	}
	if count, err := result.RowsAffected(); err != nil {
		return false, err
	} else if count != 1 {
		return false, ErrInvalidCredential
	}
	replaced, err := storeSealKey(ctx, tx, publicKey, s.now().Unix())
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if replaced {
		s.dropAllPending()
	}
	return replaced, nil
}
