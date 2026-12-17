package web

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"wa2agent/internal/auth"
)

// The vault half of the assistant connection. The shared portal is the OAuth
// authorization server the client talks to; it sends the owner's browser here to
// approve, and forwards token and MCP requests to this vault by the routing
// tag in each code and token. Approval needs the owner session; tokens need
// PKCE and the grant secret they carry (see auth/oauth.go).

type oauthAccessContext struct{}
type oauthSendTokenContext struct{}

// oauthRequest is one authorization request, as the client sent it.
type oauthRequest struct {
	ClientID            string `json:"clientId"`
	RedirectURI         string `json:"redirectUri"`
	State               string `json:"state"`
	CodeChallenge       string `json:"codeChallenge"`
	CodeChallengeMethod string `json:"codeChallengeMethod"`
	Resource            string `json:"resource"`
}

// portal returns the shared sign-in origin, or "" when this vault has none.
func (s *Server) portal(ctx context.Context) (string, error) {
	_, portalURL, err := s.cfg.Auth.GetLoginConfig(ctx)
	if errors.Is(err, auth.ErrInvalidCredential) {
		return "", nil
	}
	return portalURL, err
}

// check validates a request against this vault's portal. Errors are safe to
// show; none of them redirects anywhere.
func (q oauthRequest) check(portalURL string, development bool) error {
	name := "your assistant"
	if auth.ValidAssistantClientRedirect(q.ClientID, q.RedirectURI, development) {
		name = auth.AssistantName(q.ClientID, q.RedirectURI)
	}
	switch {
	case portalURL == "":
		return fmt.Errorf("This vault is not set up for %s yet.", name)
	case q.ClientID == "" || len(q.ClientID) > auth.MaxOAuthClientID:
		return errors.New("The request did not name the app that is connecting.")
	case !auth.ValidAssistantClientRedirect(q.ClientID, q.RedirectURI, development):
		return errors.New("This request does not match an allowed app callback, so it cannot connect.")
	case q.CodeChallengeMethod != "S256" || !auth.ValidPKCEValue(q.CodeChallenge):
		return fmt.Errorf("The request is missing its security check. Start again from %s.", name)
	case len(q.State) > 1024:
		return fmt.Errorf("The request is too long. Start again from %s.", name)
	case q.Resource != "" && strings.TrimSuffix(q.Resource, "/") != portalURL+"/mcp":
		return fmt.Errorf("The request is for a different address. Start again from %s.", name)
	}
	return nil
}

func oauthRequestFromQuery(v url.Values) (oauthRequest, error) {
	if v.Get("response_type") != "code" {
		return oauthRequest{}, errors.New("This sign-in request is not supported. Start again from your assistant.")
	}
	return oauthRequest{ClientID: v.Get("client_id"), RedirectURI: v.Get("redirect_uri"), State: v.Get("state"), CodeChallenge: v.Get("code_challenge"), CodeChallengeMethod: v.Get("code_challenge_method"), Resource: v.Get("resource")}, nil
}

// authorizePage serves the approval page. The page itself checks the owner
// session with same-origin requests, which carry the strict session cookie
// even though ChatGPT's cross-site navigation did not.
func (s *Server) authorizePage(w http.ResponseWriter, r *http.Request) {
	portalURL, err := s.portal(r.Context())
	s.observe(r.Context(), "auth_storage", err)
	if err != nil {
		oauthErrorPage(w, 503, "Sign-in is temporarily unavailable. Try again in a minute.")
		return
	}
	q, err := oauthRequestFromQuery(r.URL.Query())
	if err == nil {
		err = q.check(portalURL, s.cfg.Development)
	}
	if err != nil {
		oauthErrorPage(w, 400, err.Error())
		return
	}
	body, err := assets.ReadFile("assets/connect.html")
	if err != nil {
		oauthErrorPage(w, 503, "Sign-in is temporarily unavailable.")
		return
	}
	name := html.EscapeString(auth.AssistantName(q.ClientID, q.RedirectURI))
	page := strings.ReplaceAll(string(body), "ChatGPT", name)
	if s.cfg.SendingEnabled {
		// An authorization URL is public. Reveal the current vault policy only
		// to a signed-in owner. Same-origin JS also refreshes this after navigation.
		message := "If Sending is on in your vault, this assistant can also send to your shared chats."
		if cookie, err := r.Cookie("wv_session"); err == nil {
			owner, err := s.cfg.Auth.CheckSession(r.Context(), cookie.Value)
			if err != nil {
				s.observe(r.Context(), "auth_storage", err)
				oauthErrorPage(w, 503, "Sign-in is temporarily unavailable.")
				return
			}
			if owner {
				settings, err := s.cfg.Data.SendingSettings()
				if err != nil {
					s.observe(r.Context(), "settings_storage", err)
					oauthErrorPage(w, 503, "Sending settings are unavailable. Try again in a minute.")
					return
				}
				message = "If you turn on Sending in your vault, this assistant can also send to your shared chats."
				if settings.Sending {
					message = "Sending is on in your vault: this assistant can also send to your shared chats."
				}
			}
		}
		page = strings.Replace(page, "Read-only. Disconnect", `<span id="connect-sending">`+message+`</span> Disconnect`, 1)
	}
	attributes := `id="connect-title" data-assistant-name="` + name + `"`
	if s.cfg.Auth.ReviewerEnabled() {
		attributes += ` data-reviewer="true"`
	}
	if _, hosted := auth.HostedAssistant(q.RedirectURI); !hosted {
		attributes += ` data-local-agent="true"`
		page = strings.Replace(page, "Continue only if you started this setup or asked your own AI assistant to help. If anyone else sent you this page or asked for a code, press Cancel.", "Only approve if you just started this connection on your own computer or asked your own AI assistant to help.", 1)
		page = strings.Replace(page, "not a WhatsApp or "+name+" password", "not a WhatsApp or agent password", 1)
	}
	page = strings.Replace(page, `id="connect-title"`, attributes, 1)
	// The vault sends code checks through its configured portal so every
	// browser shares the same attempt limit. Other vault pages stay same-origin.
	csp := strings.Replace(w.Header().Get("Content-Security-Policy"), "connect-src 'self';", "connect-src 'self' "+portalURL+";", 1)
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := w.Write([]byte(page)); err == nil {
		s.noteAuthorizeViewed(time.Now())
	}
}

func oauthErrorPage(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write([]byte(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Connect your assistant</title><link rel="stylesheet" href="/design/folio.css"><link rel="stylesheet" href="/assets/style.css"></head><body><main class="workspace"><section class="welcome"><h1>Connect your assistant.</h1><p role="alert">` + html.EscapeString(message) + `</p></section></main></body></html>`))
}

// approveOAuth is the owner's Allow. A matching private key connects at once;
// an empty key creates a pending connection for later owner approval.
func (s *Server) approveOAuth(w http.ResponseWriter, r *http.Request) {
	var input struct {
		oauthRequest
		Key     string `json:"key"`
		SetupID string `json:"setupId"`
		// NewKey is reserved for first-time setup when no key is enrolled.
		NewKey bool `json:"newKey,omitempty"`
	}
	if !decode(w, r, &input) {
		return
	}
	portalURL, err := s.portal(r.Context())
	s.observe(r.Context(), "auth_storage", err)
	if err != nil {
		problem(w, 503, "Sign-in is temporarily unavailable.")
		return
	}
	if err := input.check(portalURL, s.cfg.Development); err != nil {
		problem(w, 400, err.Error())
		return
	}
	if input.NewKey {
		_, err := s.cfg.Auth.SealKey(r.Context())
		if err == nil {
			writeJSON(w, 409, map[string]string{"error": "Your vault already has a key. Paste it here, or replace it on your vault page.", "code": "key_exists"})
			return
		}
		if !errors.Is(err, auth.ErrNoSealKey) {
			s.observe(r.Context(), "auth_storage", err)
			problem(w, 503, "Your key could not be checked. Try again.")
			return
		}
	}
	var private *ecdh.PrivateKey
	if strings.TrimSpace(input.Key) != "" {
		var ok bool
		private, ok = parsePrivateKey(input.Key)
		if !ok {
			problem(w, 400, "That is not a vault key. Keys start with wa2k1_.")
			return
		}
	}
	if input.NewKey {
		if private == nil {
			problem(w, 400, "Create your encryption key first.")
			return
		}
		id, err := base64.RawURLEncoding.Strict().DecodeString(input.SetupID)
		if err != nil || len(id) != 32 {
			problem(w, 400, "The setup request is invalid. Restart the connection from your assistant.")
			return
		}
		if !s.saveFirstSealKey(w, r, base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())) {
			return
		}
	}
	enrolled, err := s.cfg.Auth.SealKey(r.Context())
	if errors.Is(err, auth.ErrNoSealKey) {
		problem(w, 409, "Create your encryption key first.")
		return
	}
	s.observe(r.Context(), "auth_storage", err)
	if err != nil {
		problem(w, 503, "Your key could not be checked. Try again.")
		return
	}
	public := ""
	var privateBytes []byte
	if private != nil {
		public = base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
		privateBytes = private.Bytes()
	}
	if private != nil && public != enrolled {
		writeJSON(w, 400, map[string]string{"error": "This key does not match your vault. Use the key from your setup note.", "code": "key_mismatch"})
		return
	}
	cookie, _ := r.Cookie("wv_session")
	ticket, created, err := s.cfg.Auth.BeginOAuth(r.Context(), auth.OAuthApproval{
		Route: auth.OAuthRoute(s.public.String()), ClientID: input.ClientID, RedirectURI: input.RedirectURI,
		CodeChallenge: input.CodeChallenge, State: input.State, Resource: input.Resource,
		PrivateKey: privateBytes, PublicKey: public,
		SetupID: input.SetupID, SetupSession: cookie.Value,
	})
	if errors.Is(err, auth.ErrInvalidCredential) {
		problem(w, 409, "This setup request changed. Restart the connection from your assistant.")
		return
	}
	if errors.Is(err, auth.ErrSealKeyMismatch) {
		writeJSON(w, 400, map[string]string{"error": "This key does not match your vault. Use the key from your setup note.", "code": "key_mismatch"})
		return
	}
	if errors.Is(err, auth.ErrOAuthGrantLimit) {
		problem(w, 409, "This vault already has five assistant connections. Disconnect one before adding another.")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not connect "+auth.AssistantName(input.ClientID, input.RedirectURI)+". Try again.")
		return
	}
	pending := private == nil && !s.cfg.Auth.ReviewerEnabled()
	if created {
		// Every new connection emails the owner: a pending one asks for
		// approval, an active one (made with the browser's key) reports it.
		if !s.cfg.Auth.ReviewerEnabled() {
			s.notifyAssistantConnection(r.Context(), auth.AssistantName(input.ClientID, input.RedirectURI), !pending)
		}
		s.cfg.Reporter.Event("oauth_approved", false)
	}
	writeJSON(w, 200, map[string]any{"ticket": ticket, "pending": pending})
}

func (s *Server) doneOAuth(w http.ResponseWriter, r *http.Request) {
	var input struct {
		oauthRequest
		Ticket string `json:"ticket"`
	}
	if !decode(w, r, &input) {
		return
	}
	portalURL, err := s.portal(r.Context())
	s.observe(r.Context(), "auth_storage", err)
	if err != nil {
		problem(w, 503, "Sign-in is temporarily unavailable.")
		return
	}
	if err := input.check(portalURL, s.cfg.Development); err != nil {
		problem(w, 400, err.Error())
		return
	}
	route := auth.OAuthRoute(s.public.String())
	code, err := s.cfg.Auth.FinishOAuth(r.Context(), auth.OAuthApproval{
		Route: route, ClientID: input.ClientID, RedirectURI: input.RedirectURI,
		CodeChallenge: input.CodeChallenge, State: input.State,
	}, input.Ticket)
	if errors.Is(err, auth.ErrInvalidCredential) {
		problem(w, 401, "This assistant setup has expired or was already completed. Start again from your assistant.")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not finish connecting your assistant. Try again.")
		return
	}
	target, _ := url.Parse(input.RedirectURI)
	query := target.Query()
	query.Set("code", code)
	if input.State != "" {
		query.Set("state", input.State)
	}
	query.Set("iss", portalURL)
	target.RawQuery = query.Encode()
	// Return through the portal, which remembers this browser's vault for the
	// next approval and then sends it on to ChatGPT.
	done := url.Values{"route": {route}, "to": {target.String()}}
	// The proof lets the portal set its cookie only for a real approval.
	if key, err := s.cfg.Auth.LoginRequestKey(r.Context()); err == nil {
		expires := time.Now().Add(5 * time.Minute).Unix()
		done.Set("expires", strconv.FormatInt(expires, 10))
		done.Set("proof", auth.ApprovalProof(key, route, target.String(), expires))
	}
	writeJSON(w, 200, map[string]string{"redirect": portalURL + "/oauth/done?" + done.Encode()})
}

// approvalTarget turns a forwarded ChatGPT request into this vault's
// approval path, after the same checks the approval page applies.
func (s *Server) approvalTarget(ctx context.Context, rawQuery string) (string, bool) {
	if len(rawQuery) > 4096 {
		return "", false
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", false
	}
	q, err := oauthRequestFromQuery(values)
	if err != nil {
		return "", false
	}
	portalURL, err := s.portal(ctx)
	if err != nil || q.check(portalURL, s.cfg.Development) != nil {
		return "", false
	}
	return "/oauth/authorize?" + values.Encode(), true
}

// parsePrivateKey accepts the setup note's wa2k1_ form or the bare 32 bytes
// the browser hands over, both base64url.
func parsePrivateKey(value string) (*ecdh.PrivateKey, bool) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "wa2k1_")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 32 {
		return nil, false
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	return key, err == nil
}

// oauthToken is the token endpoint, reached through the portal. Clients are
// public (PKCE), so there is no client secret to check.
func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := r.ParseForm(); err != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	var tokens auth.OAuthTokens
	var err error
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		tokens, err = s.cfg.Auth.ExchangeOAuthCode(r.Context(), r.PostForm.Get("code"), r.PostForm.Get("code_verifier"), r.PostForm.Get("redirect_uri"), r.PostForm.Get("client_id"))
	case "refresh_token":
		tokens, err = s.cfg.Auth.RefreshOAuth(r.Context(), r.PostForm.Get("refresh_token"))
	default:
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	if errors.Is(err, auth.ErrInvalidCredential) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if r.PostForm.Get("grant_type") == "authorization_code" {
		s.cfg.Reporter.Event("oauth_token_issued", false)
	}
	writeJSON(w, 200, map[string]any{"access_token": tokens.AccessToken, "token_type": "Bearer", "expires_in": tokens.ExpiresIn, "refresh_token": tokens.RefreshToken})
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func oauthGrantID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		problem(w, 400, "That assistant connection is invalid.")
		return 0, false
	}
	return id, true
}

func (s *Server) oauthGrantKey(w http.ResponseWriter, r *http.Request) {
	id, ok := oauthGrantID(w, r)
	if !ok {
		return
	}
	public, err := s.cfg.Auth.OAuthGrantPendingKey(r.Context(), id)
	if errors.Is(err, auth.ErrOAuthGrant) {
		problem(w, 404, "That pending assistant connection no longer exists.")
		return
	}
	s.observe(r.Context(), "auth_storage", err)
	if err != nil {
		problem(w, 503, "The assistant connection is temporarily unavailable.")
		return
	}
	writeJSON(w, 200, map[string]string{"pendingPublicKey": public})
}

func (s *Server) approveOAuthGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := oauthGrantID(w, r)
	if !ok {
		return
	}
	var input struct {
		SealedKey string `json:"sealedKey"`
		PublicKey string `json:"publicKey"`
	}
	if !decode(w, r, &input) {
		return
	}
	err := s.cfg.Auth.ApproveOAuthGrant(r.Context(), id, input.SealedKey, input.PublicKey)
	if errors.Is(err, auth.ErrSealKeyMismatch) {
		writeJSON(w, 400, map[string]string{"error": "This key does not match your vault. Use the key from your setup note.", "code": "key_mismatch"})
		return
	}
	if errors.Is(err, auth.ErrOAuthAlreadyApproved) {
		problem(w, 409, "Already approved.")
		return
	}
	if errors.Is(err, auth.ErrOAuthGrant) {
		problem(w, 404, "That pending assistant connection no longer exists.")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not approve this assistant. Try again.")
		return
	}
	name := "your assistant"
	if grants, listErr := s.cfg.Auth.OAuthGrants(r.Context()); listErr == nil {
		for _, grant := range grants {
			if grant.ID == id {
				name = grant.Name
				break
			}
		}
	}
	s.notifyAssistantConnection(r.Context(), name, true)
	s.cfg.Reporter.Event("oauth_approved", false)
	writeJSON(w, 200, map[string]any{"id": id, "approved": true})
}

func (s *Server) rejectOAuthGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := oauthGrantID(w, r)
	if !ok {
		return
	}
	err := s.cfg.Auth.RejectOAuthGrant(r.Context(), id)
	if errors.Is(err, auth.ErrOAuthGrant) {
		problem(w, 404, "That pending assistant connection no longer exists.")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not reject this assistant. Try again.")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "rejected": true})
}

func (s *Server) disconnectOAuthGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := oauthGrantID(w, r)
	if !ok {
		return
	}
	confirmLast := r.URL.Query().Get("confirm_last") == "1"
	err := s.cfg.Auth.DisconnectOAuthGrant(r.Context(), id, confirmLast)
	if errors.Is(err, auth.ErrOAuthGrant) {
		problem(w, 404, "That active assistant connection no longer exists.")
		return
	}
	if errors.Is(err, auth.ErrOAuthLastGrant) {
		problem(w, 409, "Confirm before disconnecting your last assistant.")
		return
	}
	s.observe(r.Context(), "auth_write", err)
	if err != nil {
		problem(w, 503, "Could not disconnect your assistant. Try again.")
		return
	}
	s.cfg.Reporter.Event("oauth_disconnected", false)
	writeJSON(w, 200, map[string]any{"id": id, "disconnected": true})
}

func (s *Server) notifyAssistantConnection(ctx context.Context, name string, approved bool) {
	owner, _, err := s.cfg.Auth.GetLoginConfig(ctx)
	if err != nil || owner == "" || s.cfg.SendAssistantConnection == nil {
		log.Print("assistant connection email unavailable")
		return
	}
	if err := s.cfg.SendAssistantConnection(ctx, owner, name, s.public.String(), approved); err != nil {
		s.observe(ctx, "confirmation_email", err)
		log.Print("assistant connection email failed")
	}
}

// assistantAuth authenticates a ChatGPT access token and puts the unwrapped
// key in the request context for this request only.
func (s *Server) assistantAuth(w http.ResponseWriter, r *http.Request, next http.Handler, token string) {
	access, err := s.cfg.Auth.OAuthAccess(r.Context(), token)
	if err != nil && !errors.Is(err, auth.ErrInvalidCredential) {
		s.observe(r.Context(), "auth_storage", err)
		problem(w, 503, "Agent access is temporarily unavailable.")
		return
	}
	if err != nil {
		if portalURL, _ := s.portal(r.Context()); portalURL != "" {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", resource_metadata="`+portalURL+`/.well-known/oauth-protected-resource"`)
		}
		problem(w, 401, "Your assistant connection has expired or was disconnected.")
		return
	}
	identity, err := auth.OAuthGrantIdentity(token)
	if err != nil {
		problem(w, 401, "Your assistant connection has expired or was disconnected.")
		return
	}
	ctx := context.WithValue(r.Context(), oauthAccessContext{}, access)
	if s.cfg.SendingEnabled && !access.Pending {
		ctx = context.WithValue(ctx, oauthSendTokenContext{}, token)
	}
	ctx = context.WithValue(ctx, telemetryCredentialKey{}, identity)
	next.ServeHTTP(w, r.WithContext(ctx))
}

// assistantFields are the get_messages fields opened for the assistant.
var assistantFields = append(append([]string(nil), sealedFields...), "buttons", "media_text")

// openMessages returns copies of messages with sealed fields opened. A value
// that does not open becomes null and marks the message unreadable.
func openMessages(key []byte, messages []map[string]any) []map[string]any {
	private, err := ecdh.X25519().NewPrivateKey(key)
	out := make([]map[string]any, 0, len(messages))
	for _, message := range messages {
		opened := make(map[string]any, len(message)+1)
		for k, v := range message {
			opened[k] = v
		}
		id, _ := message["msg_id"].(string)
		for _, field := range assistantFields {
			value, ok := message[field].(string)
			if !ok || value == "" {
				continue
			}
			plain, openErr := openSealed(private, id, value)
			if err != nil || openErr != nil {
				opened[field] = nil
				opened["unreadable"] = true
				continue
			}
			opened[field] = plain
		}
		out = append(out, opened)
	}
	return out
}

// openSealed reverses the connector's seal: base64url(ephemeral public key 32
// | nonce 12 | ciphertext and tag); X25519, HKDF-SHA256 with the ephemeral key
// as salt, AES-256-GCM with the message ID as associated data.
func openSealed(private *ecdh.PrivateKey, msgID, value string) (string, error) {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(data) < 32+12+16 {
		return "", errors.New("not a sealed value")
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(data[:32])
	if err != nil {
		return "", err
	}
	shared, err := private.ECDH(ephemeral)
	if err != nil {
		return "", err
	}
	key, err := hkdf.Key(sha256.New, shared, data[:32], "wa2agent-e2e-v0", 32)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, data[32:44], data[44:], []byte(msgID))
	return string(plain), err
}
