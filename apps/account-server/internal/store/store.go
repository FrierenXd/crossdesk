package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound         = errors.New("not found")
	ErrConflict         = errors.New("conflict")
	ErrDeviceOwnedOther = errors.New("device already owned by another user")
	ErrInvalidInvite    = errors.New("invalid invite code")
)

const (
	DefaultUserMaxBitrateBps = 20_000_000
	MinUserMaxBitrateBps     = 300_000
	MaxUserMaxBitrateBps     = 100_000_000
)

func NormalizeUserMaxBitrateBps(v int) int {
	if v <= 0 {
		return DefaultUserMaxBitrateBps
	}
	if v < MinUserMaxBitrateBps {
		return MinUserMaxBitrateBps
	}
	if v > MaxUserMaxBitrateBps {
		return MaxUserMaxBitrateBps
	}
	return v
}

func ValidUserMaxBitrateBps(v int) bool {
	return v >= MinUserMaxBitrateBps && v <= MaxUserMaxBitrateBps
}

type User struct {
	ID            int64  `json:"id"`
	Username      string `json:"username"`
	DisplayName   string `json:"display_name"`
	PasswordHash  string `json:"-"`
	RelayToken    string `json:"-"`
	Role          string `json:"role"`
	Disabled      bool   `json:"disabled"`
	MaxBitrateBps int    `json:"max_bitrate_bps"`
	DeviceCount   int    `json:"device_count,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
	LastLoginAt   int64  `json:"last_login_at"`
}

type InviteCode struct {
	Code      string `json:"code"`
	Note      string `json:"note"`
	Role      string `json:"role"`
	MaxUses   int    `json:"max_uses"`
	UsedCount int    `json:"used_count"`
	ExpiresAt int64  `json:"expires_at"`
	Revoked   bool   `json:"revoked"`
	CreatedBy int64  `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

type RefreshToken struct {
	ID          string
	UserID      int64
	TokenHash   string
	DeviceLabel string
	ExpiresAt   int64
	Revoked     bool
	CreatedAt   int64
}

type Device struct {
	ID                int64  `json:"id"`
	OwnerUserID       int64  `json:"owner_user_id"`
	OwnerUsername     string `json:"owner_username,omitempty"`
	DeviceID          string `json:"device_id"`
	Relation          string `json:"relation"`
	Alias             string `json:"alias"`
	Hostname          string `json:"hostname"`
	OS                string `json:"os"`
	GroupName         string `json:"group_name"`
	EncryptedPassword string `json:"-"`
	HasPassword       bool   `json:"has_password"`
	LastSeenAt        int64  `json:"last_seen_at"`
	OnlineRecent      bool   `json:"online_recent"`
	InControl         bool   `json:"in_control"`
	ControlledBy      string `json:"controlled_by"`
	ControlUpdatedAt  int64  `json:"control_updated_at"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

type Store struct {
	db *sql.DB
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", dbPath)
	} else {
		dsn = "file::memory:?cache=shared&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	display_name TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'user',
	disabled INTEGER NOT NULL DEFAULT 0,
	max_bitrate_bps INTEGER NOT NULL DEFAULT 20000000,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	last_login_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS invite_codes (
	code TEXT PRIMARY KEY,
	note TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'user',
	max_uses INTEGER NOT NULL DEFAULT 1,
	used_count INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL DEFAULT 0,
	revoked INTEGER NOT NULL DEFAULT 0,
	created_by INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
	id TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	device_label TEXT NOT NULL DEFAULT '',
	expires_at INTEGER NOT NULL,
	revoked INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);

CREATE TABLE IF NOT EXISTS devices (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_user_id INTEGER NOT NULL,
	device_id TEXT NOT NULL,
	relation TEXT NOT NULL DEFAULT 'owned',
	alias TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	os TEXT NOT NULL DEFAULT '',
	group_name TEXT NOT NULL DEFAULT '',
	encrypted_password TEXT NOT NULL DEFAULT '',
	has_password INTEGER NOT NULL DEFAULT 0,
	last_seen_at INTEGER NOT NULL DEFAULT 0,
	in_control INTEGER NOT NULL DEFAULT 0,
	controlled_by TEXT NOT NULL DEFAULT '',
	control_updated_at INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	UNIQUE(owner_user_id, device_id),
	FOREIGN KEY(owner_user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_devices_owner ON devices(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_devices_device_id ON devices(device_id);

CREATE TABLE IF NOT EXISTS app_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_nodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	region TEXT NOT NULL DEFAULT 'global',
	host TEXT NOT NULL,
	port INTEGER NOT NULL DEFAULT 3478,
	encrypted_auth_secret TEXT NOT NULL,
	supports_udp INTEGER NOT NULL DEFAULT 1,
	supports_tcp INTEGER NOT NULL DEFAULT 1,
	enabled INTEGER NOT NULL DEFAULT 1,
	priority INTEGER NOT NULL DEFAULT 100,
	max_sessions INTEGER NOT NULL DEFAULT 0,
	note TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	UNIQUE(host, port)
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	alterStatements := []string{
		`ALTER TABLE devices ADD COLUMN in_control INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE devices ADD COLUMN controlled_by TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE devices ADD COLUMN control_updated_at INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN relay_token TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN max_bitrate_bps INTEGER NOT NULL DEFAULT 20000000`,
	}
	for _, stmt := range alterStatements {
		if _, err := s.db.Exec(stmt); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return err
			}
		}
	}
	if _, err := s.db.Exec(`UPDATE users SET max_bitrate_bps = ? WHERE max_bitrate_bps <= 0`, DefaultUserMaxBitrateBps); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_relay_token ON users(relay_token) WHERE relay_token != ''`); err != nil {
		return err
	}
	if err := s.backfillRelayTokens(); err != nil {
		return err
	}
	return nil
}

func generateRelayToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Store) backfillRelayTokens() error {
	rows, err := s.db.Query(`SELECT id FROM users WHERE relay_token = ''`)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	for _, id := range ids {
		tok, err := generateRelayToken()
		if err != nil {
			return err
		}
		if _, err := s.db.Exec(`UPDATE users SET relay_token = ? WHERE id = ? AND relay_token = ''`, tok, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count)
	return count, err
}

func (s *Store) CreateUser(ctx context.Context, username, displayName, passwordHash, role string) (*User, error) {
	return s.CreateUserWithMaxBitrate(ctx, username, displayName, passwordHash, role, DefaultUserMaxBitrateBps)
}

func (s *Store) CreateUserWithMaxBitrate(ctx context.Context, username, displayName, passwordHash, role string, maxBitrateBps int) (*User, error) {
	now := time.Now().Unix()
	username = strings.ToLower(strings.TrimSpace(username))
	if displayName == "" {
		displayName = username
	}
	if role != "admin" {
		role = "user"
	}
	maxBitrateBps = NormalizeUserMaxBitrateBps(maxBitrateBps)
	relayToken, err := generateRelayToken()
	if err != nil {
		return nil, err
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO users (username, display_name, password_hash, relay_token, role, disabled, max_bitrate_bps, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)`,
		username, displayName, passwordHash, relayToken, role, maxBitrateBps, now, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrConflict
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return s.GetUserByID(ctx, id)
}

func (s *Store) RegisterWithInvite(ctx context.Context, username, displayName, passwordHash, inviteCode string) (*User, error) {
	now := time.Now().Unix()
	username = strings.ToLower(strings.TrimSpace(username))
	code := strings.ToUpper(strings.TrimSpace(inviteCode))
	if displayName == "" {
		displayName = username
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var role string
	var maxUses, usedCount, revoked int
	var expiresAt int64
	err = tx.QueryRowContext(ctx,
		`SELECT role, max_uses, used_count, expires_at, revoked FROM invite_codes WHERE code = ?`,
		code).Scan(&role, &maxUses, &usedCount, &expiresAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalidInvite
	}
	if err != nil {
		return nil, err
	}
	if revoked != 0 || (maxUses > 0 && usedCount >= maxUses) || (expiresAt > 0 && now > expiresAt) {
		return nil, ErrInvalidInvite
	}

	relayToken, err := generateRelayToken()
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO users (username, display_name, password_hash, relay_token, role, disabled, max_bitrate_bps, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)`,
		username, displayName, passwordHash, relayToken, role, DefaultUserMaxBitrateBps, now, now)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrConflict
		}
		return nil, err
	}
	uid, _ := res.LastInsertId()

	if _, err := tx.ExecContext(ctx,
		`UPDATE invite_codes SET used_count = used_count + 1 WHERE code = ?`, code); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUserByID(ctx, uid)
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, display_name, password_hash, relay_token, role, disabled, max_bitrate_bps, created_at, updated_at, last_login_at
		 FROM users WHERE username = ?`, username)
	return scanUser(row)
}

func (s *Store) GetUserByID(ctx context.Context, id int64) (*User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, display_name, password_hash, relay_token, role, disabled, max_bitrate_bps, created_at, updated_at, last_login_at
		 FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func (s *Store) GetUserByRelayToken(ctx context.Context, token string) (*User, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx,
		`SELECT id, username, display_name, password_hash, relay_token, role, disabled, max_bitrate_bps, created_at, updated_at, last_login_at
		 FROM users WHERE relay_token = ?`, token)
	return scanUser(row)
}

func (s *Store) ResetUserRelayToken(ctx context.Context, userID int64) (string, error) {
	token, err := generateRelayToken()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET relay_token = ?, updated_at = ? WHERE id = ?`,
		token, now, userID)
	if err != nil {
		return "", err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return "", ErrNotFound
	}
	return token, nil
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM app_settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now)
	return err
}

func scanUser(row *sql.Row) (*User, error) {
	var u User
	var disabled int
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.PasswordHash, &u.RelayToken, &u.Role, &disabled, &u.MaxBitrateBps, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.Disabled = disabled != 0
	u.MaxBitrateBps = NormalizeUserMaxBitrateBps(u.MaxBitrateBps)
	return &u, nil
}

func (s *Store) TouchUserLogin(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, time.Now().Unix(), userID)
	return err
}

func (s *Store) UpdateUserPassword(ctx context.Context, userID int64, passwordHash string) error {
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`, passwordHash, now, userID)
	return err
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT u.id, u.username, u.display_name, u.role, u.disabled, u.max_bitrate_bps, u.created_at, u.updated_at, u.last_login_at,
		       COUNT(d.id) AS device_count
		FROM users u
		LEFT JOIN devices d ON d.owner_user_id = u.id
		GROUP BY u.id
		ORDER BY u.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		var u User
		var disabled int
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &disabled, &u.MaxBitrateBps, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt, &u.DeviceCount); err != nil {
			return nil, err
		}
		u.Disabled = disabled != 0
		u.MaxBitrateBps = NormalizeUserMaxBitrateBps(u.MaxBitrateBps)
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) UpdateUserAdmin(ctx context.Context, id int64, displayName *string, role *string, disabled *bool, passwordHash *string, maxBitrateBps *int) (*User, error) {
	u, err := s.GetUserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if displayName != nil {
		u.DisplayName = strings.TrimSpace(*displayName)
	}
	if role != nil && (*role == "admin" || *role == "user") {
		u.Role = *role
	}
	if disabled != nil {
		u.Disabled = *disabled
	}
	if passwordHash != nil {
		u.PasswordHash = *passwordHash
	}
	if maxBitrateBps != nil {
		u.MaxBitrateBps = NormalizeUserMaxBitrateBps(*maxBitrateBps)
	}
	now := time.Now().Unix()
	disInt := 0
	if u.Disabled {
		disInt = 1
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE users SET display_name = ?, role = ?, disabled = ?, password_hash = ?, max_bitrate_bps = ?, updated_at = ? WHERE id = ?`,
		u.DisplayName, u.Role, disInt, u.PasswordHash, u.MaxBitrateBps, now, id)
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		_, _ = s.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?`, id)
	}
	return s.GetUserByID(ctx, id)
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SaveRefreshToken(ctx context.Context, rt RefreshToken) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, user_id, token_hash, device_label, expires_at, revoked, created_at)
		 VALUES (?, ?, ?, ?, ?, 0, ?)`,
		rt.ID, rt.UserID, rt.TokenHash, rt.DeviceLabel, rt.ExpiresAt, rt.CreatedAt)
	return err
}

func (s *Store) GetRefreshTokenByHash(ctx context.Context, hash string) (*RefreshToken, error) {
	var rt RefreshToken
	var revoked int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, token_hash, device_label, expires_at, revoked, created_at
		 FROM refresh_tokens WHERE token_hash = ?`, hash).
		Scan(&rt.ID, &rt.UserID, &rt.TokenHash, &rt.DeviceLabel, &rt.ExpiresAt, &revoked, &rt.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rt.Revoked = revoked != 0
	return &rt, nil
}

func (s *Store) RevokeRefreshTokenByHash(ctx context.Context, hash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?`, hash)
	return err
}

func (s *Store) RevokeAllUserTokens(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?`, userID)
	return err
}

func (s *Store) CreateInvite(ctx context.Context, invite InviteCode) (*InviteCode, error) {
	invite.Code = strings.ToUpper(strings.TrimSpace(invite.Code))
	if invite.Role != "admin" {
		invite.Role = "user"
	}
	if invite.MaxUses <= 0 {
		invite.MaxUses = 1
	}
	invite.CreatedAt = time.Now().Unix()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO invite_codes (code, note, role, max_uses, used_count, expires_at, revoked, created_by, created_at)
		 VALUES (?, ?, ?, ?, 0, ?, 0, ?, ?)`,
		invite.Code, invite.Note, invite.Role, invite.MaxUses, invite.ExpiresAt, invite.CreatedBy, invite.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &invite, nil
}

func (s *Store) ListInvites(ctx context.Context) ([]InviteCode, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT code, note, role, max_uses, used_count, expires_at, revoked, created_by, created_at
		 FROM invite_codes ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InviteCode{}
	for rows.Next() {
		var inv InviteCode
		var revoked int
		if err := rows.Scan(&inv.Code, &inv.Note, &inv.Role, &inv.MaxUses, &inv.UsedCount, &inv.ExpiresAt, &revoked, &inv.CreatedBy, &inv.CreatedAt); err != nil {
			return nil, err
		}
		inv.Revoked = revoked != 0
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *Store) RevokeInvite(ctx context.Context, code string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE invite_codes SET revoked = 1 WHERE code = ?`, strings.ToUpper(strings.TrimSpace(code)))
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) BindOwnedDevice(ctx context.Context, userID int64, deviceID, alias, hostname, osName, groupName, encPassword string, hasPassword, force, inControl bool, controlledBy string) (*Device, error) {
	now := time.Now().Unix()
	inControlInt := 0
	if inControl {
		inControlInt = 1
	} else {
		controlledBy = ""
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingOwnerID int64
	err = tx.QueryRowContext(ctx,
		`SELECT owner_user_id FROM devices WHERE device_id = ? AND relation = 'owned' AND owner_user_id != ? LIMIT 1`,
		deviceID, userID).Scan(&existingOwnerID)
	if err == nil {
		if !force {
			return nil, ErrDeviceOwnedOther
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM devices WHERE device_id = ? AND relation = 'owned' AND owner_user_id != ?`,
			deviceID, userID); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	var existingID int64
	var curAlias, curGroup, curEncPwd string
	var curHasPwd int
	err = tx.QueryRowContext(ctx,
		`SELECT id, alias, group_name, encrypted_password, has_password FROM devices WHERE owner_user_id = ? AND device_id = ?`,
		userID, deviceID).Scan(&existingID, &curAlias, &curGroup, &curEncPwd, &curHasPwd)

	if errors.Is(err, sql.ErrNoRows) {
		if alias == "" {
			alias = hostname
		}
		if alias == "" {
			alias = deviceID
		}
		hasPwdInt := 0
		if hasPassword {
			hasPwdInt = 1
		}
		_, err = tx.ExecContext(ctx,
				`INSERT INTO devices (owner_user_id, device_id, relation, alias, hostname, os, group_name, encrypted_password, has_password, last_seen_at, in_control, controlled_by, control_updated_at, created_at, updated_at)
				 VALUES (?, ?, 'owned', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				userID, deviceID, alias, hostname, osName, groupName, encPassword, hasPwdInt, now, inControlInt, controlledBy, now, now, now)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		finalAlias := curAlias
		if alias != "" {
			finalAlias = alias
		} else if finalAlias == "" {
			finalAlias = hostname
		}
		finalGroup := curGroup
		if groupName != "" {
			finalGroup = groupName
		}
		finalEnc := curEncPwd
		finalHas := curHasPwd
		if hasPassword {
			finalEnc = encPassword
			finalHas = 1
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE devices
			 SET relation = 'owned', alias = ?, hostname = ?, os = ?, group_name = ?,
				     encrypted_password = ?, has_password = ?, last_seen_at = ?, in_control = ?, controlled_by = ?, control_updated_at = ?, updated_at = ?
			 WHERE id = ?`,
				finalAlias, hostname, osName, finalGroup, finalEnc, finalHas, now, inControlInt, controlledBy, now, now, existingID)
		if err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE devices SET last_seen_at = ?, in_control = ?, controlled_by = ?, control_updated_at = ?
		 WHERE device_id = ?`,
		now, inControlInt, controlledBy, now, deviceID); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUserDevice(ctx, userID, deviceID)
}

func (s *Store) UpsertSavedDevice(ctx context.Context, userID int64, deviceID, alias, groupName, osName, encPassword string, hasPassword bool) (*Device, error) {
	now := time.Now().Unix()
	existing, err := s.GetUserDevice(ctx, userID, deviceID)
	if errors.Is(err, ErrNotFound) {
		if alias == "" {
			alias = deviceID
		}
		hasPwdInt := 0
		if hasPassword {
			hasPwdInt = 1
		}
		_, err = s.db.ExecContext(ctx,
			`INSERT INTO devices (owner_user_id, device_id, relation, alias, hostname, os, group_name, encrypted_password, has_password, last_seen_at, created_at, updated_at)
			 VALUES (?, ?, 'saved', ?, '', ?, ?, ?, ?, 0, ?, ?)`,
			userID, deviceID, alias, osName, groupName, encPassword, hasPwdInt, now, now)
		if err != nil {
			return nil, err
		}
		return s.GetUserDevice(ctx, userID, deviceID)
	}
	if err != nil {
		return nil, err
	}
	finalAlias := existing.Alias
	if alias != "" {
		finalAlias = alias
	}
	finalGroup := existing.GroupName
	if groupName != "" {
		finalGroup = groupName
	}
	finalOS := existing.OS
	if osName != "" {
		finalOS = osName
	}
	finalEnc := existing.EncryptedPassword
	finalHas := 0
	if existing.HasPassword {
		finalHas = 1
	}
	if hasPassword {
		finalEnc = encPassword
		finalHas = 1
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE devices SET alias = ?, group_name = ?, os = ?, encrypted_password = ?, has_password = ?, updated_at = ?
		 WHERE id = ?`,
		finalAlias, finalGroup, finalOS, finalEnc, finalHas, now, existing.ID)
	if err != nil {
		return nil, err
	}
	return s.GetUserDevice(ctx, userID, deviceID)
}

func (s *Store) UpdateUserDevice(ctx context.Context, userID int64, deviceID string, alias *string, groupName *string, osName *string, encPassword *string, clearPassword bool) (*Device, error) {
	dev, err := s.GetUserDevice(ctx, userID, deviceID)
	if err != nil {
		return nil, err
	}
	if alias != nil {
		dev.Alias = strings.TrimSpace(*alias)
	}
	if groupName != nil {
		dev.GroupName = strings.TrimSpace(*groupName)
	}
	if osName != nil {
		dev.OS = strings.TrimSpace(*osName)
	}
	if clearPassword {
		dev.EncryptedPassword = ""
		dev.HasPassword = false
	} else if encPassword != nil && *encPassword != "" {
		dev.EncryptedPassword = *encPassword
		dev.HasPassword = true
	}
	hasPwdInt := 0
	if dev.HasPassword {
		hasPwdInt = 1
	}
	now := time.Now().Unix()
	_, err = s.db.ExecContext(ctx,
		`UPDATE devices SET alias = ?, group_name = ?, os = ?, encrypted_password = ?, has_password = ?, updated_at = ?
		 WHERE id = ?`,
		dev.Alias, dev.GroupName, dev.OS, dev.EncryptedPassword, hasPwdInt, now, dev.ID)
	if err != nil {
		return nil, err
	}
	return s.GetUserDevice(ctx, userID, deviceID)
}

func (s *Store) HeartbeatDevice(ctx context.Context, userID int64, deviceID, hostname, osName string, encPassword *string, inControl *bool, controlledBy *string) (*Device, error) {
	dev, err := s.GetUserDevice(ctx, userID, deviceID)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if hostname != "" {
		dev.Hostname = hostname
	}
	if osName != "" {
		dev.OS = osName
	}
	hasPwdInt := 0
	if dev.HasPassword {
		hasPwdInt = 1
	}
	if encPassword != nil && *encPassword != "" {
		dev.EncryptedPassword = *encPassword
		hasPwdInt = 1
	}
	inControlInt := 0
	if dev.InControl {
		inControlInt = 1
	}
	finalControlledBy := dev.ControlledBy
	finalControlUpdated := dev.ControlUpdatedAt
	if inControl != nil {
		if *inControl {
			inControlInt = 1
			if controlledBy != nil {
				finalControlledBy = strings.TrimSpace(*controlledBy)
			}
		} else {
			inControlInt = 0
			finalControlledBy = ""
		}
		finalControlUpdated = now
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE devices SET hostname = ?, os = ?, encrypted_password = ?, has_password = ?, last_seen_at = ?, in_control = ?, controlled_by = ?, control_updated_at = ?, updated_at = ?
		 WHERE id = ?`,
		dev.Hostname, dev.OS, dev.EncryptedPassword, hasPwdInt, now, inControlInt, finalControlledBy, finalControlUpdated, now, dev.ID)
	if err != nil {
		return nil, err
	}
	_, _ = s.db.ExecContext(ctx,
		`UPDATE devices SET last_seen_at = ?, in_control = ?, controlled_by = ?, control_updated_at = ?
		 WHERE device_id = ? AND id != ?`,
		now, inControlInt, finalControlledBy, finalControlUpdated, deviceID, dev.ID)
	return s.GetUserDevice(ctx, userID, deviceID)
}

func (s *Store) MarkDeviceOffline(ctx context.Context, userID int64, deviceID string) error {
	var exists int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM devices WHERE owner_user_id = ? AND device_id = ? AND relation = 'owned'`,
		userID, deviceID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = s.db.ExecContext(ctx,
		`UPDATE devices SET last_seen_at = 0, in_control = 0, controlled_by = '', control_updated_at = 0, updated_at = ?
		 WHERE device_id = ?`,
		now, deviceID)
	return err
}

func (s *Store) ListOwnerUserIDsByDevice(ctx context.Context, deviceID string) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT owner_user_id FROM devices WHERE device_id = ?`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) DeleteUserDevice(ctx context.Context, userID int64, deviceID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE owner_user_id = ? AND device_id = ?`, userID, deviceID)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func normalizeDeviceTelemetry(d *Device, now int64) {
	d.OnlineRecent = d.LastSeenAt > 0 && now-d.LastSeenAt <= 50
	if d.InControl && (d.ControlUpdatedAt == 0 || now-d.ControlUpdatedAt > 50) {
		d.InControl = false
		d.ControlledBy = ""
	}
	if !d.InControl {
		d.ControlledBy = ""
	}
}

func (s *Store) GetUserDevice(ctx context.Context, userID int64, deviceID string) (*Device, error) {
	var d Device
	var hasPwd int
	var inCtrl int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, owner_user_id, device_id, relation, alias, hostname, os, group_name, encrypted_password, has_password, last_seen_at, in_control, controlled_by, control_updated_at, created_at, updated_at
		 FROM devices WHERE owner_user_id = ? AND device_id = ?`, userID, deviceID).
		Scan(&d.ID, &d.OwnerUserID, &d.DeviceID, &d.Relation, &d.Alias, &d.Hostname, &d.OS, &d.GroupName, &d.EncryptedPassword, &hasPwd, &d.LastSeenAt, &inCtrl, &d.ControlledBy, &d.ControlUpdatedAt, &d.CreatedAt, &d.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.HasPassword = hasPwd != 0
	d.InControl = inCtrl != 0
	normalizeDeviceTelemetry(&d, time.Now().Unix())
	return &d, nil
}

func (s *Store) ListUserDevices(ctx context.Context, userID int64) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, owner_user_id, device_id, relation, alias, hostname, os, group_name, encrypted_password, has_password, last_seen_at, in_control, controlled_by, control_updated_at, created_at, updated_at
		FROM devices
		WHERE owner_user_id = ?
		ORDER BY CASE WHEN relation = 'owned' THEN 0 ELSE 1 END, group_name ASC, updated_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().Unix()
	out := []Device{}
	for rows.Next() {
		var d Device
		var hasPwd int
		var inCtrl int
		if err := rows.Scan(&d.ID, &d.OwnerUserID, &d.DeviceID, &d.Relation, &d.Alias, &d.Hostname, &d.OS, &d.GroupName, &d.EncryptedPassword, &hasPwd, &d.LastSeenAt, &inCtrl, &d.ControlledBy, &d.ControlUpdatedAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		d.HasPassword = hasPwd != 0
		d.InControl = inCtrl != 0
		normalizeDeviceTelemetry(&d, now)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) ListAllDevicesAdmin(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.owner_user_id, u.username, d.device_id, d.relation, d.alias, d.hostname, d.os, d.group_name, d.has_password, d.last_seen_at, d.in_control, d.controlled_by, d.control_updated_at, d.created_at, d.updated_at
		FROM devices d
		JOIN users u ON u.id = d.owner_user_id
		ORDER BY d.updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().Unix()
	out := []Device{}
	for rows.Next() {
		var d Device
		var hasPwd int
		var inCtrl int
		if err := rows.Scan(&d.ID, &d.OwnerUserID, &d.OwnerUsername, &d.DeviceID, &d.Relation, &d.Alias, &d.Hostname, &d.OS, &d.GroupName, &hasPwd, &d.LastSeenAt, &inCtrl, &d.ControlledBy, &d.ControlUpdatedAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		d.HasPassword = hasPwd != 0
		d.InControl = inCtrl != 0
		normalizeDeviceTelemetry(&d, now)
		out = append(out, d)
	}
	return out, rows.Err()
}
