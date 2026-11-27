// Package config loads settings from a .env file and the environment.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"
)

type Config struct {
	Addr        string `env:"APP_ADDR" envDefault:":8080"`
	DatabaseURL string `env:"DATABASE_URL,required,unset"`
	// 32 random bytes, hex encoded (64 chars). Generate: openssl rand -hex 32
	CSRFAuthKey string `env:"CSRF_AUTH_KEY,required,unset"`

	CookieSecure      bool          `env:"COOKIE_SECURE" envDefault:"true"`
	TrustProxyHeaders bool          `env:"TRUST_PROXY_HEADERS" envDefault:"false"`
	SessionLifetime   time.Duration `env:"SESSION_LIFETIME" envDefault:"12h"`
	SessionIdle       time.Duration `env:"SESSION_IDLE_TIMEOUT" envDefault:"1h"`

	LoginMaxAttempts    int           `env:"LOGIN_MAX_ATTEMPTS" envDefault:"5"`
	LockoutDuration     time.Duration `env:"LOCKOUT_DURATION" envDefault:"15m"`
	LoginRatePerMinute  int           `env:"LOGIN_RATE_PER_MINUTE" envDefault:"10"`
	PasswordMinLength   int           `env:"PASSWORD_MIN_LENGTH" envDefault:"12"`
	ForcePasswordChange bool          `env:"FORCE_PASSWORD_CHANGE" envDefault:"true"`

	AdminUsername string `env:"ADMIN_USERNAME" envDefault:"admin"`
	AdminPassword string `env:"ADMIN_PASSWORD,unset"`
	AdminFullName string `env:"ADMIN_FULL_NAME" envDefault:"System Administrator"`

	LogLevel  string `env:"LOG_LEVEL" envDefault:"info"`
	LogFormat string `env:"LOG_FORMAT" envDefault:"text"` // text | json
}

// Load reads envFile (if present) then the process environment; real env vars win.
func Load(envFile string) (Config, []byte, error) {
	if err := godotenv.Load(envFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Config{}, nil, fmt.Errorf("load %s: %w", envFile, err)
	}
	cfg, err := env.ParseAs[Config]()
	if err != nil {
		return Config{}, nil, err
	}
	key, err := hex.DecodeString(cfg.CSRFAuthKey)
	if err != nil || len(key) != 32 {
		return Config{}, nil, errors.New("CSRF_AUTH_KEY must be 64 hex characters (32 bytes)")
	}
	if cfg.PasswordMinLength < 8 {
		return Config{}, nil, errors.New("PASSWORD_MIN_LENGTH must be at least 8")
	}
	if cfg.LoginMaxAttempts < 1 || cfg.LoginRatePerMinute < 1 {
		return Config{}, nil, errors.New("LOGIN_MAX_ATTEMPTS and LOGIN_RATE_PER_MINUTE must be >= 1")
	}
	return cfg, key, nil
}
