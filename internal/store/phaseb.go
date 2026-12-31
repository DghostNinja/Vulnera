package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"vulnera/internal/model"
)

// ---------- users ----------

func (s *Store) CountUsers() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n
}

func (s *Store) CreateUser(u *model.User) error {
	if u.Username == "" {
		return fmt.Errorf("username required")
	}
	if u.ID == "" {
		u.ID = model.NewID("usr")
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = model.Now()
	}
	if u.Role == "" {
		u.Role = "viewer"
	}
	_, err := s.db.Exec(`INSERT INTO users(id,username,display_name,password_hash,role,created_at,last_login_at) VALUES(?,?,?,?,?,?,?)`,
		u.ID, u.Username, u.DisplayName, u.PasswordHash, u.Role, ts(u.CreatedAt), tsPtr(u.LastLoginAt))
	return err
}

func scanUser(row interface{ Scan(...any) error }) (*model.User, error) {
	var u model.User
	var created string
	var last sql.NullString
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.Role, &created, &last); err != nil {
		return nil, err
	}
	u.CreatedAt = parseTS(created)
	u.LastLoginAt = parseTSNull(last)
	return &u, nil
}

const userCols = `id,username,COALESCE(display_name,''),password_hash,role,created_at,last_login_at`

func (s *Store) GetUser(id string) (*model.User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
}

func (s *Store) GetUserByUsername(username string) (*model.User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE username=?`, username))
}

// FindUserForLogin accepts the username or, when unambiguous, the displayed
// display name. Exact username wins; otherwise a single case-insensitive
// match on username or display name is accepted.
func (s *Store) FindUserForLogin(login string) (*model.User, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return nil, sql.ErrNoRows
	}
	if u, err := s.GetUserByUsername(login); err == nil {
		return u, nil
	}
	rows, err := s.db.Query(`SELECT `+userCols+` FROM users WHERE lower(username)=lower(?) OR lower(display_name)=lower(?)`, login, login)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var matches []*model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		matches = append(matches, u)
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	return nil, sql.ErrNoRows
}

func (s *Store) ListUsers() ([]model.User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
		if u.Role == "admin" {
			if last, _ := s.lastLogin(u.ID); last != nil {
				out[len(out)-1].LastLoginAt = last
			}
		}
	}
	return out, nil
}

func (s *Store) lastLogin(userID string) (*time.Time, error) {
	var last sql.NullString
	err := s.db.QueryRow(`SELECT last_login_at FROM users WHERE id=?`, userID).Scan(&last)
	if err != nil {
		return nil, err
	}
	return parseTSNull(last), nil
}

func (s *Store) UpdateUserPassword(id, hash string) error {
	_, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE id=?`, hash, id)
	return err
}

func (s *Store) UpdateUser(u *model.User) error {
	_, err := s.db.Exec(`UPDATE users SET display_name=?, role=? WHERE id=?`, u.DisplayName, u.Role, u.ID)
	return err
}

func (s *Store) TouchUserLogin(id string, t time.Time) error {
	_, err := s.db.Exec(`UPDATE users SET last_login_at=? WHERE id=?`, ts(t), id)
	return err
}

func (s *Store) DeleteUser(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM sessions WHERE user_id=?`,
		`DELETE FROM api_tokens WHERE user_id=?`,
		`DELETE FROM project_members WHERE user_id=?`,
		`DELETE FROM chat_messages WHERE session_id IN (SELECT id FROM chat_sessions WHERE user_id=?)`,
		`DELETE FROM chat_sessions WHERE user_id=?`,
		`DELETE FROM users WHERE id=?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- sessions ----------

func (s *Store) CreateSession(token, userID string, expires time.Time) error {
	now := model.Now()
	_, err := s.db.Exec(`INSERT INTO sessions(token,user_id,created_at,expires_at) VALUES(?,?,?,?)`,
		token, userID, ts(now), ts(expires))
	return err
}

func (s *Store) GetSessionUser(token string) (*model.User, error) {
	var userID, expires string
	err := s.db.QueryRow(`SELECT user_id,expires_at FROM sessions WHERE token=?`, token).Scan(&userID, &expires)
	if err != nil {
		return nil, err
	}
	if !parseTS(expires).After(model.Now()) {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token=?`, token)
		return nil, sql.ErrNoRows
	}
	return s.GetUser(userID)
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token=?`, token)
	return err
}

func (s *Store) DeleteUserSessions(userID string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

func (s *Store) DeleteExpiredSessions() error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, ts(model.Now()))
	return err
}

// ---------- audit ----------

func (s *Store) InsertAudit(e *model.AuditEntry) error {
	if e.ID == "" {
		e.ID = model.NewID("aud")
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = model.Now()
	}
	_, err := s.db.Exec(`INSERT INTO audits(id,timestamp,actor,action,resource,detail,ip) VALUES(?,?,?,?,?,?,?)`,
		e.ID, ts(e.Timestamp), e.Actor, e.Action, e.Resource, e.Detail, e.IP)
	return err
}

func (s *Store) ListAudits(limit int) ([]model.AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT id,timestamp,COALESCE(actor,''),COALESCE(action,''),COALESCE(resource,''),COALESCE(detail,''),COALESCE(ip,'') FROM audits ORDER BY timestamp DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AuditEntry{}
	for rows.Next() {
		var e model.AuditEntry
		var t string
		if err := rows.Scan(&e.ID, &t, &e.Actor, &e.Action, &e.Resource, &e.Detail, &e.IP); err != nil {
			return nil, err
		}
		e.Timestamp = parseTS(t)
		out = append(out, e)
	}
	return out, nil
}

// ---------- ai audits ----------

func (s *Store) InsertAIAudit(e *model.AIAuditEntry) error {
	if e.ID == "" {
		e.ID = model.NewID("aia")
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = model.Now()
	}
	ext := 0
	if e.External {
		ext = 1
	}
	_, err := s.db.Exec(`INSERT INTO ai_audits(id,timestamp,scan_id,provider,model,task,prompt_tokens,completion_tokens,cost_usd,redactions,duration_ms,error,external) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, ts(e.Timestamp), e.ScanID, e.Provider, e.Model, e.Task, e.PromptTokens, e.CompletionTokens, e.CostUSD, e.Redactions, e.DurationMS, e.Error, ext)
	return err
}

func (s *Store) ListAIAudits(limit int) ([]model.AIAuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT id,timestamp,COALESCE(scan_id,''),COALESCE(provider,''),COALESCE(model,''),COALESCE(task,''),COALESCE(prompt_tokens,0),COALESCE(completion_tokens,0),COALESCE(cost_usd,0),COALESCE(redactions,0),COALESCE(duration_ms,0),COALESCE(error,''),external FROM ai_audits ORDER BY timestamp DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AIAuditEntry{}
	for rows.Next() {
		var e model.AIAuditEntry
		var t string
		var ext int
		if err := rows.Scan(&e.ID, &t, &e.ScanID, &e.Provider, &e.Model, &e.Task, &e.PromptTokens, &e.CompletionTokens, &e.CostUSD, &e.Redactions, &e.DurationMS, &e.Error, &ext); err != nil {
			return nil, err
		}
		e.Timestamp = parseTS(t)
		e.External = ext != 0
		out = append(out, e)
	}
	return out, nil
}

// ---------- api keys ----------

func (s *Store) CreateAPIKey(k *model.APIKey) error {
	if k.ID == "" {
		k.ID = model.NewID("key")
	}
	if k.CreatedAt.IsZero() {
		k.CreatedAt = model.Now()
	}
	if k.Owner == "" {
		k.Owner = "workspace"
	}
	disabled := 0
	if k.Disabled {
		disabled = 1
	}
	_, err := s.db.Exec(`INSERT INTO api_keys(id,owner,provider,label,ciphertext,last4,created_at,last_used_at,disabled) VALUES(?,?,?,?,?,?,?,?,?)`,
		k.ID, k.Owner, k.Provider, k.Label, k.Ciphertext, k.Last4, ts(k.CreatedAt), tsPtr(k.LastUsedAt), disabled)
	return err
}

func scanAPIKey(sc interface{ Scan(...any) error }) (*model.APIKey, error) {
	var k model.APIKey
	var created string
	var last sql.NullString
	var disabled int
	if err := sc.Scan(&k.ID, &k.Owner, &k.Provider, &k.Label, &k.Ciphertext, &k.Last4, &created, &last, &disabled); err != nil {
		return nil, err
	}
	k.CreatedAt = parseTS(created)
	k.LastUsedAt = parseTSNull(last)
	k.Disabled = disabled != 0
	return &k, nil
}

const apiKeyCols = `id,owner,provider,COALESCE(label,''),ciphertext,COALESCE(last4,''),created_at,last_used_at,disabled`

func (s *Store) ListAPIKeys(owner string) ([]model.APIKey, error) {
	var rows *sql.Rows
	var err error
	if owner != "" {
		rows, err = s.db.Query(`SELECT `+apiKeyCols+` FROM api_keys WHERE owner=? ORDER BY created_at DESC`, owner)
	} else {
		rows, err = s.db.Query(`SELECT ` + apiKeyCols + ` FROM api_keys ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.APIKey{}
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	return out, nil
}

func (s *Store) GetAPIKey(id string) (*model.APIKey, error) {
	return scanAPIKey(s.db.QueryRow(`SELECT `+apiKeyCols+` FROM api_keys WHERE id=?`, id))
}

func (s *Store) FindAPIKey(owner, provider string) (*model.APIKey, error) {
	return scanAPIKey(s.db.QueryRow(`SELECT `+apiKeyCols+` FROM api_keys WHERE owner=? AND LOWER(provider)=LOWER(?) AND disabled=0 ORDER BY created_at DESC LIMIT 1`, owner, provider))
}

func (s *Store) UpdateAPIKeyCiphertext(id, ciphertext, last4 string) error {
	_, err := s.db.Exec(`UPDATE api_keys SET ciphertext=?, last4=? WHERE id=?`, ciphertext, last4, id)
	return err
}

func (s *Store) SetAPIKeyDisabled(id string, disabled bool) error {
	v := 0
	if disabled {
		v = 1
	}
	_, err := s.db.Exec(`UPDATE api_keys SET disabled=? WHERE id=?`, v, id)
	return err
}

func (s *Store) TouchAPIKey(id string, t time.Time) error {
	_, err := s.db.Exec(`UPDATE api_keys SET last_used_at=? WHERE id=?`, ts(t), id)
	return err
}

func (s *Store) DeleteAPIKey(id string) error {
	_, err := s.db.Exec(`DELETE FROM api_keys WHERE id=?`, id)
	return err
}

// ---------- personal access tokens ----------

func (s *Store) CreateAPIToken(t *model.APIToken) error {
	if t.ID == "" {
		t.ID = model.NewID("tok")
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = model.Now()
	}
	_, err := s.db.Exec(`INSERT INTO api_tokens(id,user_id,name,prefix,token_hash,created_at,last_used_at,expires_at) VALUES(?,?,?,?,?,?,?,?)`,
		t.ID, t.UserID, t.Name, t.Prefix, t.TokenHash, ts(t.CreatedAt), tsPtr(t.LastUsedAt), tsPtr(t.ExpiresAt))
	return err
}

func scanAPIToken(sc interface{ Scan(...any) error }) (*model.APIToken, error) {
	var t model.APIToken
	var created string
	var last, exp sql.NullString
	if err := sc.Scan(&t.ID, &t.UserID, &t.Name, &t.Prefix, &t.TokenHash, &created, &last, &exp); err != nil {
		return nil, err
	}
	t.CreatedAt = parseTS(created)
	t.LastUsedAt = parseTSNull(last)
	t.ExpiresAt = parseTSNull(exp)
	return &t, nil
}

const apiTokenCols = `id,user_id,COALESCE(name,''),COALESCE(prefix,''),token_hash,created_at,last_used_at,expires_at`

func (s *Store) ListAPITokens(userID string) ([]model.APIToken, error) {
	var rows *sql.Rows
	var err error
	if userID != "" {
		rows, err = s.db.Query(`SELECT `+apiTokenCols+` FROM api_tokens WHERE user_id=? ORDER BY created_at DESC`, userID)
	} else {
		rows, err = s.db.Query(`SELECT ` + apiTokenCols + ` FROM api_tokens ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.APIToken{}
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, nil
}

func (s *Store) GetAPIToken(id string) (*model.APIToken, error) {
	return scanAPIToken(s.db.QueryRow(`SELECT `+apiTokenCols+` FROM api_tokens WHERE id=?`, id))
}

func (s *Store) FindAPITokenByHash(hash string) (*model.APIToken, error) {
	t, err := scanAPIToken(s.db.QueryRow(`SELECT `+apiTokenCols+` FROM api_tokens WHERE token_hash=?`, hash))
	if err != nil {
		return nil, err
	}
	if t.ExpiresAt != nil && !t.ExpiresAt.After(model.Now()) {
		_, _ = s.db.Exec(`DELETE FROM api_tokens WHERE id=?`, t.ID)
		return nil, sql.ErrNoRows
	}
	return t, nil
}

func (s *Store) TouchAPIToken(id string, t time.Time) error {
	_, err := s.db.Exec(`UPDATE api_tokens SET last_used_at=? WHERE id=?`, ts(t), id)
	return err
}

func (s *Store) DeleteAPIToken(id string) error {
	_, err := s.db.Exec(`DELETE FROM api_tokens WHERE id=?`, id)
	return err
}

// ---------- chat ----------

func (s *Store) CreateChatSession(cs *model.ChatSession) error {
	if cs.ID == "" {
		cs.ID = model.NewID("chat")
	}
	now := model.Now()
	if cs.CreatedAt.IsZero() {
		cs.CreatedAt = now
	}
	cs.UpdatedAt = now
	if cs.Title == "" {
		cs.Title = "New chat"
	}
	_, err := s.db.Exec(`INSERT INTO chat_sessions(id,user_id,title,provider,model,project_id,finding_id,scan_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		cs.ID, cs.UserID, cs.Title, cs.Provider, cs.Model, cs.ProjectID, cs.FindingID, cs.ScanID, ts(cs.CreatedAt), ts(cs.UpdatedAt))
	return err
}

func scanChatSession(sc interface{ Scan(...any) error }) (*model.ChatSession, error) {
	var cs model.ChatSession
	var created, updated string
	if err := sc.Scan(&cs.ID, &cs.UserID, &cs.Title, &cs.Provider, &cs.Model, &cs.ProjectID, &cs.FindingID, &cs.ScanID, &created, &updated); err != nil {
		return nil, err
	}
	cs.CreatedAt = parseTS(created)
	cs.UpdatedAt = parseTS(updated)
	return &cs, nil
}

const chatSessionCols = `id,user_id,COALESCE(title,''),COALESCE(provider,''),COALESCE(model,''),COALESCE(project_id,''),COALESCE(finding_id,''),COALESCE(scan_id,''),created_at,updated_at`

func (s *Store) GetChatSession(id string) (*model.ChatSession, error) {
	return scanChatSession(s.db.QueryRow(`SELECT `+chatSessionCols+` FROM chat_sessions WHERE id=?`, id))
}

func (s *Store) ListChatSessions(userID string) ([]model.ChatSession, error) {
	var rows *sql.Rows
	var err error
	if userID != "" {
		rows, err = s.db.Query(`SELECT `+chatSessionCols+` FROM chat_sessions WHERE user_id=? ORDER BY updated_at DESC`, userID)
	} else {
		rows, err = s.db.Query(`SELECT ` + chatSessionCols + ` FROM chat_sessions ORDER BY updated_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ChatSession{}
	for rows.Next() {
		cs, err := scanChatSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *cs)
	}
	return out, nil
}

func (s *Store) UpdateChatSession(cs *model.ChatSession) error {
	cs.UpdatedAt = model.Now()
	_, err := s.db.Exec(`UPDATE chat_sessions SET title=?,provider=?,model=?,project_id=?,finding_id=?,scan_id=?,updated_at=? WHERE id=?`,
		cs.Title, cs.Provider, cs.Model, cs.ProjectID, cs.FindingID, cs.ScanID, ts(cs.UpdatedAt), cs.ID)
	return err
}

func (s *Store) DeleteChatSession(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM chat_messages WHERE session_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM chat_sessions WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AddChatMessage(m *model.ChatMessage) error {
	if m.ID == "" {
		m.ID = model.NewID("msg")
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = model.Now()
	}
	cit, _ := json.Marshal(m.Citations)
	_, err := s.db.Exec(`INSERT INTO chat_messages(id,session_id,role,content,citations,tokens,created_at) VALUES(?,?,?,?,?,?,?)`,
		m.ID, m.SessionID, m.Role, m.Content, string(cit), m.Tokens, ts(m.CreatedAt))
	if err == nil {
		_, _ = s.db.Exec(`UPDATE chat_sessions SET updated_at=? WHERE id=?`, ts(m.CreatedAt), m.SessionID)
	}
	return err
}

func (s *Store) ListChatMessages(sessionID string) ([]model.ChatMessage, error) {
	rows, err := s.db.Query(`SELECT id,session_id,role,content,COALESCE(citations,'[]'),COALESCE(tokens,0),created_at FROM chat_messages WHERE session_id=? ORDER BY created_at ASC, rowid ASC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ChatMessage{}
	for rows.Next() {
		var m model.ChatMessage
		var cit, created string
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Role, &m.Content, &cit, &m.Tokens, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cit), &m.Citations)
		m.CreatedAt = parseTS(created)
		out = append(out, m)
	}
	return out, nil
}

// ProjectIDsForUser returns project ids visible to a user. Admins get nil
// (meaning all projects).
func (s *Store) ProjectIDsForUser(u *model.User) ([]string, error) {
	if u == nil {
		return []string{}, nil
	}
	if u.Role == "admin" {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT project_id FROM project_members WHERE user_id=?`, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			out = append(out, id)
		}
	}
	return out, nil
}

func (s *Store) ProjectMemberUsers(projectID string) ([]model.User, error) {
	rows, err := s.db.Query(`SELECT u.id,u.username,COALESCE(u.display_name,''),u.password_hash,u.role,u.created_at,u.last_login_at FROM project_members m JOIN users u ON u.id=m.user_id WHERE m.project_id=? ORDER BY u.username`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, nil
}

func (s *Store) RemoveProjectMember(projectID, userID string) error {
	_, err := s.db.Exec(`DELETE FROM project_members WHERE project_id=? AND user_id=?`, projectID, userID)
	return err
}

func (s *Store) ProjectExists(id string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM projects WHERE id=?`, id).Scan(&n)
	return n > 0
}

var _ = strings.TrimSpace

func (s *Store) AddFindingEvent(findingID, action, actor, note string) error {
	_, err := s.db.Exec(`INSERT INTO finding_events(id,finding_id,action,actor,note,created_at) VALUES(?,?,?,?,?,?)`,
		model.NewID("evt"), findingID, action, actor, note, ts(model.Now()))
	return err
}
