package store

import (
	"database/sql"
	"time"
)

// SaveThreatModel stores the latest generated threat model payload for a project.
func (s *Store) SaveThreatModel(projectID, payload string, generatedAt time.Time) error {
	now := time.Now().UTC()
	_, err := s.db.Exec(`INSERT INTO threat_models(project_id,payload,generated_at,updated_at) VALUES(?,?,?,?)
		ON CONFLICT(project_id) DO UPDATE SET payload=excluded.payload, generated_at=excluded.generated_at, updated_at=excluded.updated_at`,
		projectID, payload, ts(generatedAt), ts(now))
	return err
}

func (s *Store) GetThreatModel(projectID string) (string, time.Time, error) {
	var payload, generated string
	err := s.db.QueryRow(`SELECT payload, generated_at FROM threat_models WHERE project_id=?`, projectID).Scan(&payload, &generated)
	if err == sql.ErrNoRows {
		return "", time.Time{}, sql.ErrNoRows
	}
	if err != nil {
		return "", time.Time{}, err
	}
	return payload, parseTS(generated), nil
}

func (s *Store) DeleteThreatModel(projectID string) error {
	_, err := s.db.Exec(`DELETE FROM threat_models WHERE project_id=?`, projectID)
	return err
}
