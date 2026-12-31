package store

// SaveScanCheckpoint stores the latest resumable stage snapshot for a scan.
func (s *Store) SaveScanCheckpoint(scanID, data string) error {
	_, err := s.db.Exec(`UPDATE scans SET checkpoint=? WHERE id=?`, data, scanID)
	return err
}

func (s *Store) GetScanCheckpoint(scanID string) (string, error) {
	var data string
	err := s.db.QueryRow(`SELECT COALESCE(checkpoint,'') FROM scans WHERE id=?`, scanID).Scan(&data)
	return data, err
}

func (s *Store) ClearScanCheckpoint(scanID string) error {
	_, err := s.db.Exec(`UPDATE scans SET checkpoint=NULL WHERE id=?`, scanID)
	return err
}
