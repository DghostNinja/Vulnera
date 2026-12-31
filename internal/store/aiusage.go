package store

import (
	"encoding/json"
	"strings"

	"vulnera/internal/model"
)

func (s *Store) AIUsageForScan(scanID string) (*model.AIUsage, error) {
	return s.aiUsage("WHERE scan_id = ?", scanID)
}

func (s *Store) AITokenTotals() (*model.AIUsage, error) {
	return s.aiUsage("")
}

func (s *Store) aiUsage(where string, args ...any) (*model.AIUsage, error) {
	q := `SELECT COALESCE(SUM(prompt_tokens),0),COALESCE(SUM(completion_tokens),0),COUNT(*),COALESCE(SUM(cost_usd),0) FROM ai_audits ` + where
	u := &model.AIUsage{}
	if err := s.db.QueryRow(q, args...).Scan(&u.PromptTokens, &u.CompletionTokens, &u.Calls, &u.CostUSD); err != nil {
		return nil, err
	}
	u.TotalTokens = u.PromptTokens + u.CompletionTokens
	mq := `SELECT DISTINCT model FROM ai_audits WHERE COALESCE(model,'') <> '' ` + strings.Replace(where, "WHERE ", "AND ", 1)
	rows, err := s.db.Query(mq+" ORDER BY model", args...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var m string
			if rows.Scan(&m) == nil && m != "" {
				u.Models = append(u.Models, m)
			}
		}
	}
	return u, nil
}

func (s *Store) SaveAIModelEval(e *model.AIModelEval) error {
	if e.ID == "" {
		e.ID = model.NewID("aie")
	}
	if e.EvaluatedAt.IsZero() {
		e.EvaluatedAt = model.Now()
	}
	payload, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO ai_model_evals(id,provider,model,evaluated_at,payload) VALUES(?,?,?,?,?)`, e.ID, e.Provider, e.Model, ts(e.EvaluatedAt), string(payload))
	return err
}

func (s *Store) LatestAIModelEval(provider, modelName string) (*model.AIModelEval, error) {
	row := s.db.QueryRow(`SELECT payload FROM ai_model_evals WHERE provider=? AND model=? ORDER BY evaluated_at DESC LIMIT 1`, provider, modelName)
	var payload string
	if err := row.Scan(&payload); err != nil {
		return nil, err
	}
	var e model.AIModelEval
	if err := json.Unmarshal([]byte(payload), &e); err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Store) ListAIModelEvals(limit int) ([]model.AIModelEval, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT payload FROM ai_model_evals ORDER BY evaluated_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AIModelEval{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var e model.AIModelEval
		if err := json.Unmarshal([]byte(payload), &e); err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}
