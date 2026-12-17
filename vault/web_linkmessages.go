package web

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"wa2agent/internal/auth"
	"wa2agent/internal/vaultdata"
)

// sealedFields are the get_messages fields the connector seals to the owner's
// key. Names, times and IDs stay readable.
var sealedFields = []string{"text", "media_caption", "filename", "reaction_emoji", "latitude", "longitude", "location_name", "location_address"}

type linkChat struct {
	JID  string `json:"jid"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// linkMessages serves the reading page: one chat's messages, still sealed, for
// a link token in the Authorization header. The chat comes from the token.
// Every read rechecks the token, its agent credential and the chat selection.
func (s *Server) linkMessages(w http.ResponseWriter, r *http.Request) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="WhatsApp vault reading page"`)
		linkProblem(w, 401, "link_invalid", "This link is not valid. Get a new link from your vault.")
		return
	}
	chat, err := s.readAuth.CheckLinkToken(r.Context(), parts[1])
	switch {
	case errors.Is(err, auth.ErrInvalidCredential):
		linkProblem(w, 401, "link_invalid", "This link is not valid. Get a new link from your vault.")
		return
	case errors.Is(err, auth.ErrLinkExpired):
		linkProblem(w, 401, "link_expired", "This link is older than 24 hours. Ask your agent to fetch the messages again.")
		return
	case errors.Is(err, auth.ErrLinkRevoked):
		linkProblem(w, 401, "credential_revoked", "Agent access changed. Reconnect the agent, then get a new link.")
		return
	case err != nil:
		s.observe(r.Context(), "auth_storage", err)
		linkProblem(w, 503, "unavailable", "The vault is temporarily unavailable. Try again later.")
		return
	}
	query := vaultdata.Query{ChatID: chat, Cursor: r.URL.Query().Get("cursor")}
	if raw := r.URL.Query().Get("after"); raw != "" {
		after, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			linkProblem(w, 400, "invalid_query", "The message query is invalid.")
			return
		}
		query.After = &after
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil {
			linkProblem(w, 400, "invalid_query", "The message query is invalid.")
			return
		}
		query.Limit = limit
	}
	page, err := s.cfg.Data.GetMessages(r.Context(), query)
	s.observe(r.Context(), "message_read", err)
	if err != nil {
		switch {
		case errors.Is(err, vaultdata.ErrForbidden):
			linkProblem(w, 403, "chat_not_shared", "The owner stopped sharing this chat.")
		case errors.Is(err, vaultdata.ErrInvalidQuery):
			linkProblem(w, 400, "invalid_query", "The message query is invalid.")
		case errors.Is(err, vaultdata.ErrTooLarge):
			linkProblem(w, 413, "too_large", "A message is too large to return safely.")
		default:
			linkProblem(w, 503, "not_ready", "Vault data is not ready. Try again later.")
		}
		return
	}
	info := linkChat{JID: chat, Kind: "dm"}
	if strings.HasSuffix(chat, "@g.us") {
		info.Kind = "group"
	}
	// The name is display metadata; the permission check above already passed.
	if chats, err := s.cfg.Data.ListChats(r.Context(), true); err == nil {
		for _, c := range chats {
			if c.JID == chat {
				info.Name, info.Kind = c.Name, c.Kind
				break
			}
		}
	}
	outcome := "empty"
	if len(page.Messages) > 0 {
		outcome = "returned"
	}
	slog.Info("link_read", "outcome", outcome)
	writeJSON(w, 200, map[string]any{"chat": info, "messages": page.Messages, "nextCursor": page.NextCursor})
}

// linkProblem is a JSON error with a fixed code for the reading page. Only the
// code is logged, never the token or the chat.
func linkProblem(w http.ResponseWriter, status int, code, message string) {
	slog.Info("link_read", "outcome", code)
	writeJSON(w, status, map[string]string{"error": message, "code": code})
}
