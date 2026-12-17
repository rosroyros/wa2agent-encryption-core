package web

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"wa2agent/internal/auth"
)

// issueEnrollment gives the signed-in owner a single-use token for setting the
// seal key. The owner session and same-origin check come from s.owner.
func (s *Server) issueEnrollment(w http.ResponseWriter, r *http.Request) {
	token, err := s.cfg.Auth.IssueEnrollment(r.Context())
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not start encryption key setup. Please try again.")
		return
	}
	writeJSON(w, 200, map[string]string{"token": token})
}

// enrollSealKey stores the owner's public key. The response never repeats it.
func (s *Server) enrollSealKey(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token     string `json:"token"`
		PublicKey string `json:"publicKey"`
	}
	if !decode(w, r, &input) {
		return
	}
	replaced, err := s.cfg.Auth.EnrollSealKeyReplacing(r.Context(), input.Token, input.PublicKey)
	switch {
	case errors.Is(err, auth.ErrInvalidSealKey):
		problem(w, 400, "The encryption key is not valid. Create a new key and try again.")
		return
	case errors.Is(err, auth.ErrInvalidCredential):
		problem(w, 401, "This key setup has expired or was already used. Start again.")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not save the encryption key. Please try again.")
		return
	}
	restarted := s.restartForKey(r.Context())
	if replaced {
		// Every key change emails the owner, whichever path made it.
		go s.notifyKeyReplaced(context.WithoutCancel(r.Context()))
	}
	if !restarted {
		problem(w, 503, "The encryption key was saved, but the WhatsApp connection needs attention. Contact the operator.")
		return
	}
	writeJSON(w, 200, map[string]bool{"sealKeyEnrolled": true})
}

// restartForKey restarts running collection so the connector reads the new
// key at once and no later message is sealed to a replaced key. A pairing in
// progress ends; the owner requests a new code. A paused vault reads the key
// when it resumes.
func (s *Server) restartForKey(ctx context.Context) bool {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	settings, err := s.cfg.Data.Settings()
	s.observe(ctx, "settings_storage", err)
	if err != nil {
		return false
	}
	if !settings.CollectionEnabled {
		return true
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stopErr := s.cfg.Connector.Stop(stopCtx)
	s.endPairingLink() // A pairing in progress ends here.
	s.cfg.Reporter.Incident("connector_shutdown", stopErr != nil)
	if stopErr != nil {
		return false
	}
	err = s.cfg.Connector.Start(s.cfg.AppContext)
	s.observe(ctx, "collection_control", err)
	return err == nil
}

// replaceSealKey stores a public key sent from a key link that replace_key
// issued. The link token, bound to the current agent credential, is the only
// authority; no owner session is needed, because the owner is not present.
func (s *Server) replaceSealKey(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Token     string `json:"token"`
		PublicKey string `json:"publicKey"`
	}
	// ServeHTTP already holds the lifecycle read lock and refuses a vault being
	// deleted; taking the lock again here could deadlock behind a deletion.
	if !decode(w, r, &input) {
		return
	}
	_, err := s.cfg.Auth.ReplaceSealKey(r.Context(), input.Token, input.PublicKey)
	switch {
	case errors.Is(err, auth.ErrInvalidSealKey):
		problem(w, 400, "The encryption key is not valid. Open the key link again.")
		return
	case errors.Is(err, auth.ErrInvalidCredential):
		problem(w, 401, "This key link has expired, was already used, or belongs to a replaced agent credential. Call replace_key again for a new link.")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not save the encryption key. Please try again.")
		return
	}
	// Restart first, so new messages stop going to the lost key at once, and
	// send the notice in the background so mail never holds up the request.
	restarted := s.restartForKey(r.Context())
	// A key link always emails the owner, also when it set the first key: an
	// agent, not the owner, started it.
	go s.notifyKeyReplaced(context.WithoutCancel(r.Context()))
	if !restarted {
		// The code tells the page that the key is saved and must be kept.
		writeJSON(w, 503, map[string]string{"error": "The encryption key was saved, but the WhatsApp connection needs attention. Contact the operator.", "code": "key_saved"})
		return
	}
	writeJSON(w, 200, map[string]bool{"sealKeyEnrolled": true})
}

// notifyKeyReplaced emails the owner after either the owner or an agent
// replaces the key. It logs delivery failures and leaves the new key in place.
func (s *Server) notifyKeyReplaced(ctx context.Context) {
	owner, _, err := s.cfg.Auth.GetLoginConfig(ctx)
	if err == nil && s.cfg.SendKeyReplaced == nil {
		err = errors.New("mail sender not configured")
	}
	if err == nil {
		sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = s.cfg.SendKeyReplaced(sendCtx, owner, s.public.String(), time.Now())
		cancel()
	}
	// Log only: a new incident code would make the deployed monitor reject
	// this vault's whole telemetry snapshot until the monitor is released too.
	if err != nil {
		log.Print("key replacement notice not sent to the owner")
	}
}

func (s *Server) enrollFirstSealKey(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PublicKey string `json:"publicKey"`
	}
	if decode(w, r, &input) && s.saveFirstSealKey(w, r, input.PublicKey) {
		writeJSON(w, 200, map[string]bool{"sealKeyEnrolled": true})
	}
}

// saveFirstSealKey uses the insert-only writer, including when a setup
// session races a full owner session.
func (s *Server) saveFirstSealKey(w http.ResponseWriter, r *http.Request, public string) bool {
	err := s.cfg.Auth.EnrollFirstSealKeyByOwner(r.Context(), public)
	if errors.Is(err, auth.ErrSealKeyExists) {
		writeJSON(w, 409, map[string]string{"error": "Your vault already has a key. Paste it here, or replace it on your vault page.", "code": "key_exists"})
		return false
	}
	if errors.Is(err, auth.ErrInvalidSealKey) {
		problem(w, 400, "The new key is not valid. Try again.")
		return false
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not save the new key. Try again.")
		return false
	}
	if !s.restartForKey(r.Context()) {
		problem(w, 503, "The new key was saved, but the WhatsApp connection needs attention. Contact the operator.")
		return false
	}
	return true
}
