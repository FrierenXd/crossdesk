package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

type RelayNode struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	Region              string `json:"region"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	EncryptedAuthSecret string `json:"-"`
	SupportsUDP         bool   `json:"supports_udp"`
	SupportsTCP         bool   `json:"supports_tcp"`
	Enabled             bool   `json:"enabled"`
	Priority            int    `json:"priority"`
	MaxSessions         int    `json:"max_sessions"`
	Note                string `json:"note"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func normalizeRelayRegion(region string) string {
	r := strings.ToLower(strings.TrimSpace(region))
	if r == "" {
		return "global"
	}
	return r
}

func (s *Store) ListRelayNodes(ctx context.Context) ([]RelayNode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, region, host, port, encrypted_auth_secret, supports_udp, supports_tcp, enabled, priority, max_sessions, note, created_at, updated_at
		FROM relay_nodes
		ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RelayNode{}
	for rows.Next() {
		var n RelayNode
		var udp, tcp, enabled int
		if err := rows.Scan(
			&n.ID, &n.Name, &n.Region, &n.Host, &n.Port, &n.EncryptedAuthSecret,
			&udp, &tcp, &enabled, &n.Priority, &n.MaxSessions, &n.Note,
			&n.CreatedAt, &n.UpdatedAt,
		); err != nil {
			return nil, err
		}
		n.SupportsUDP = udp != 0
		n.SupportsTCP = tcp != 0
		n.Enabled = enabled != 0
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) GetRelayNode(ctx context.Context, id int64) (*RelayNode, error) {
	var n RelayNode
	var udp, tcp, enabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, region, host, port, encrypted_auth_secret, supports_udp, supports_tcp, enabled, priority, max_sessions, note, created_at, updated_at
		FROM relay_nodes WHERE id = ?`, id).
		Scan(
			&n.ID, &n.Name, &n.Region, &n.Host, &n.Port, &n.EncryptedAuthSecret,
			&udp, &tcp, &enabled, &n.Priority, &n.MaxSessions, &n.Note,
			&n.CreatedAt, &n.UpdatedAt,
		)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	n.SupportsUDP = udp != 0
	n.SupportsTCP = tcp != 0
	n.Enabled = enabled != 0
	return &n, nil
}

func (s *Store) CreateRelayNode(ctx context.Context, node RelayNode) (*RelayNode, error) {
	now := time.Now().Unix()
	node.Name = strings.TrimSpace(node.Name)
	node.Region = normalizeRelayRegion(node.Region)
	node.Host = strings.ToLower(strings.TrimSpace(node.Host))
	node.Note = strings.TrimSpace(node.Note)
	if node.Port <= 0 {
		node.Port = 3478
	}
	if node.Priority <= 0 {
		node.Priority = 100
	}
	if node.MaxSessions < 0 {
		node.MaxSessions = 0
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO relay_nodes(name, region, host, port, encrypted_auth_secret, supports_udp, supports_tcp, enabled, priority, max_sessions, note, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.Name, node.Region, node.Host, node.Port, node.EncryptedAuthSecret,
		boolToInt(node.SupportsUDP), boolToInt(node.SupportsTCP), boolToInt(node.Enabled),
		node.Priority, node.MaxSessions, node.Note, now, now,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrConflict
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetRelayNode(ctx, id)
}

func (s *Store) UpdateRelayNode(ctx context.Context, id int64, update func(*RelayNode)) (*RelayNode, error) {
	existing, err := s.GetRelayNode(ctx, id)
	if err != nil {
		return nil, err
	}
	update(existing)
	existing.Name = strings.TrimSpace(existing.Name)
	existing.Region = normalizeRelayRegion(existing.Region)
	existing.Host = strings.ToLower(strings.TrimSpace(existing.Host))
	existing.Note = strings.TrimSpace(existing.Note)
	if existing.Port <= 0 {
		existing.Port = 3478
	}
	if existing.Priority <= 0 {
		existing.Priority = 100
	}
	if existing.MaxSessions < 0 {
		existing.MaxSessions = 0
	}
	now := time.Now().Unix()
	_, err = s.db.ExecContext(ctx, `
		UPDATE relay_nodes
		SET name = ?, region = ?, host = ?, port = ?, encrypted_auth_secret = ?,
		    supports_udp = ?, supports_tcp = ?, enabled = ?, priority = ?, max_sessions = ?,
		    note = ?, updated_at = ?
		WHERE id = ?`,
		existing.Name, existing.Region, existing.Host, existing.Port, existing.EncryptedAuthSecret,
		boolToInt(existing.SupportsUDP), boolToInt(existing.SupportsTCP), boolToInt(existing.Enabled),
		existing.Priority, existing.MaxSessions, existing.Note, now, id,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrConflict
		}
		return nil, err
	}
	return s.GetRelayNode(ctx, id)
}

func (s *Store) DeleteRelayNode(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM relay_nodes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}
