package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr         string
	DBPath             string
	AppSecretKey       string
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	BootstrapAdmin     string
	BootstrapPassword  string
	TrustProxy         bool
	ReleaseManifestURL string
	ReleaseDownloadBaseURL string
	ReleasePageURL     string
	PublicBaseURL      string
	WebClientURL       string
	SignalClientKeys   []string
	SignalUpstreamAddr string
	SignalUpstreamHost string
	SignalUpstreamTLS  bool
	SignalAuthMode     string
	RelayCredentialTTL time.Duration
	RelayProbeInterval time.Duration
	RelayMaxICENodes   int
	MasterRelayHost     string
	MasterRelayPort     int
	MasterRelaySecret   string
	MasterRelayName     string
	MasterRelayRegion   string
	MasterRelayPriority int
}

func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:         envOrDefault("LISTEN_ADDR", ":8090"),
		DBPath:             envOrDefault("DB_PATH", "/data/account.db"),
		AppSecretKey:       strings.TrimSpace(os.Getenv("APP_SECRET_KEY")),
		AccessTokenTTL:     time.Duration(envIntOrDefault("ACCESS_TOKEN_TTL_MIN", 120)) * time.Minute,
		RefreshTokenTTL:    time.Duration(envIntOrDefault("REFRESH_TOKEN_TTL_DAYS", 30)) * 24 * time.Hour,
		BootstrapAdmin:     strings.TrimSpace(envOrDefault("ADMIN_USERNAME", "admin")),
		BootstrapPassword:  strings.TrimSpace(os.Getenv("ADMIN_PASSWORD")),
		TrustProxy:         envBoolOrDefault("TRUST_PROXY", true),
		ReleaseManifestURL: envOrDefault("RELEASE_MANIFEST_URL", "https://github.com/FrierenXd/crossdesk/releases/latest/download/version.json"),
		ReleaseDownloadBaseURL: envOrDefault("RELEASE_DOWNLOAD_BASE_URL", "https://github.com/FrierenXd/crossdesk/releases/download"),
		ReleasePageURL:     envOrDefault("RELEASE_PAGE_URL", "https://github.com/FrierenXd/crossdesk/releases/latest"),
		PublicBaseURL:      envOrDefault("PUBLIC_BASE_URL", "https://uu.chengyifei.top"),
		WebClientURL:       envOrDefault("WEB_CLIENT_URL", ""),
		SignalClientKeys:   parseCSVEnv("SIGNAL_CLIENT_KEYS"),
		SignalUpstreamAddr: envOrDefault("SIGNAL_UPSTREAM_ADDR", "host.docker.internal:9099"),
		SignalUpstreamHost: envOrDefault("SIGNAL_UPSTREAM_HOST", "uu.chengyifei.top:9099"),
		SignalUpstreamTLS:  envBoolOrDefault("SIGNAL_UPSTREAM_TLS", true),
		SignalAuthMode:     normalizeSignalAuthMode(os.Getenv("SIGNAL_AUTH_MODE")),
		RelayCredentialTTL: time.Duration(envIntRange("RELAY_CREDENTIAL_TTL_SEC", 3600, 60, 86400)) * time.Second,
		RelayProbeInterval: time.Duration(envIntNonNegative("RELAY_PROBE_INTERVAL_SEC", 30)) * time.Second,
		RelayMaxICENodes:   envIntRange("RELAY_MAX_ICE_NODES", 3, 1, 4),
		MasterRelayHost:     strings.TrimSpace(os.Getenv("MASTER_RELAY_HOST")),
		MasterRelayPort:     envIntRange("MASTER_RELAY_PORT", 3478, 1, 65535),
		MasterRelaySecret:   strings.TrimSpace(os.Getenv("MASTER_RELAY_SECRET")),
		MasterRelayName:     envOrDefault("MASTER_RELAY_NAME", "主控内置中继"),
		MasterRelayRegion:   strings.ToLower(envOrDefault("MASTER_RELAY_REGION", "global")),
		MasterRelayPriority: envIntRange("MASTER_RELAY_PRIORITY", 100, 1, 1000),
	}

	if cfg.AppSecretKey == "" {
		key, err := loadOrCreateSecretFile(filepath.Join(filepath.Dir(cfg.DBPath), ".app_secret_key"))
		if err != nil {
			return nil, fmt.Errorf("resolve APP_SECRET_KEY: %w", err)
		}
		cfg.AppSecretKey = key
	}

	return cfg, nil
}

func parseCSVEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func normalizeSignalAuthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "account_required", "account", "b":
		return "account_required"
	default:
		return "client_key"
	}
}

func loadOrCreateSecretFile(path string) (string, error) {
	if raw, err := os.ReadFile(path); err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if len(trimmed) >= 32 {
			return trimmed, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		return "", err
	}
	return secret, nil
}

func envOrDefault(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func envIntOrDefault(key string, fallback int) int {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(val)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func envIntRange(key string, fallback, minVal, maxVal int) int {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(val)
	if err != nil || parsed < minVal || parsed > maxVal {
		return fallback
	}
	return parsed
}

func envIntNonNegative(key string, fallback int) int {
	val := strings.TrimSpace(os.Getenv(key))
	if val == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(val)
	if err != nil || parsed < 0 {
		return fallback
	}
	return parsed
}

func envBoolOrDefault(key string, fallback bool) bool {
	val := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if val == "" {
		return fallback
	}
	switch val {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}
