package auth

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

// EnrollmentTTL bounds how long an owner's enrollment token can set the key.
const EnrollmentTTL = 30 * time.Minute

var (
	ErrInvalidSealKey = errors.New("invalid seal public key")
	ErrNoSealKey      = errors.New("no seal key enrolled")
	ErrSealKeyExists  = errors.New("seal key already enrolled")
)

// ValidateSealKey accepts only an unpadded base64url X25519 public key that
// yields a non-zero shared secret. The probe key agreement rejects low-order
// points, whose shared secret would be all zeros.
func ValidateSealKey(publicKey string) error {
	if len(publicKey) != 43 {
		return ErrInvalidSealKey
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(publicKey)
	if err != nil || len(raw) != 32 {
		return ErrInvalidSealKey
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return ErrInvalidSealKey
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("probe seal key: %w", err)
	}
	if _, err := probe.ECDH(peer); err != nil {
		return ErrInvalidSealKey
	}
	return nil
}

// IssueEnrollment creates a single-use enrollment token. A new token replaces
// an older unused one.
func (s *Store) IssueEnrollment(ctx context.Context) (string, error) {
	token, hash, err := newToken()
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO credentials(kind,hash,expires) VALUES('enroll',?,?)
ON CONFLICT(kind) DO UPDATE SET hash=excluded.hash,expires=excluded.expires`, hash, s.now().Add(EnrollmentTTL).Unix())
	if err != nil {
		return "", fmt.Errorf("save enrollment token: %w", err)
	}
	return token, nil
}

// EnrollSealKey consumes an unexpired enrollment token and stores the public
// key in one transaction. An invalid key leaves the token usable.
func (s *Store) EnrollSealKey(ctx context.Context, token, publicKey string) error {
	_, err := s.EnrollSealKeyReplacing(ctx, token, publicKey)
	return err
}

// EnrollSealKeyReplacing is EnrollSealKey that also reports whether an earlier,
// different key was replaced, so the caller can tell the owner.
func (s *Store) EnrollSealKeyReplacing(ctx context.Context, token, publicKey string) (bool, error) {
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
	now := s.now().Unix()
	result, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE kind='enroll' AND hash=? AND expires>?`, hash, now)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if count != 1 {
		return false, ErrInvalidCredential
	}
	replaced, err := storeSealKey(ctx, tx, publicKey, now)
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

// storeSealKey sets the public key inside tx and reports whether an earlier,
// different key was replaced.
func storeSealKey(ctx context.Context, tx *sql.Tx, publicKey string, now int64) (bool, error) {
	var previous string
	err := tx.QueryRowContext(ctx, `SELECT public_key FROM seal_key WHERE id=1`).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO seal_key(id,public_key,enrolled_at) VALUES(1,?,?)
ON CONFLICT(id) DO UPDATE SET public_key=excluded.public_key,enrolled_at=excluded.enrolled_at`, publicKey, now); err != nil {
		return false, err
	}
	replaced := previous != "" && previous != publicKey
	if replaced {
		// The assistant's stored key no longer opens new messages.
		if err := clearOAuth(ctx, tx); err != nil {
			return false, err
		}
	}
	return replaced, nil
}

// SealKey returns the enrolled public key, or ErrNoSealKey.
func (s *Store) SealKey(ctx context.Context) (string, error) {
	var key string
	err := s.db.QueryRowContext(ctx, `SELECT public_key FROM seal_key WHERE id=1`).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoSealKey
	}
	return key, err
}

// EnrolledSealKey is the connector's key source: the enrolled key, or "" when
// none is enrolled. Other read errors are returned.
func (s *Store) EnrolledSealKey(ctx context.Context) (string, error) {
	key, err := s.SealKey(ctx)
	if errors.Is(err, ErrNoSealKey) {
		return "", nil
	}
	return key, err
}

func (s *Store) SealKeyEnrolled(ctx context.Context) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM seal_key)`).Scan(&exists)
	return exists, err
}

// EnrollFirstSealKeyByOwner sets the key only while the vault has none. The
// absence check and insert are one statement, so two first-Allow requests
// cannot replace one another's key.
func (s *Store) EnrollFirstSealKeyByOwner(ctx context.Context, publicKey string) error {
	if err := ValidateSealKey(publicKey); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO seal_key(id,public_key,enrolled_at)
 SELECT 1,?,? WHERE NOT EXISTS(SELECT 1 FROM seal_key)`, publicKey, s.now().Unix())
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrSealKeyExists
	}
	return nil
}
