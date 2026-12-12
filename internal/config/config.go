package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"smb-gui/internal/fsutil"
)

const (
	// SessionLifetime is how long a login session cookie stays valid.
	SessionLifetime = 30 * 24 * time.Hour

	pbkdf2Prefix     = "pbkdf2-sha256"
	pbkdf2Iterations = 210000
	pbkdf2KeyLen     = 32
)

type AppConfig struct {
	Port          int    `json:"port"`
	PasswordHash  string `json:"password_hash"`
	PasswordSalt  string `json:"password_salt"`
	SessionSecret string `json:"session_secret"`
}

type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  AppConfig
}

// NewManager loads the config at path, creating it with defaults if it does not exist.
// If the file exists but cannot be read or parsed, an error is returned instead of
// silently falling back to defaults: the default config has no password, so falling
// back would quietly disable Web UI authentication.
func NewManager(path string) (*Manager, error) {
	m := &Manager{
		path: path,
		cfg: AppConfig{
			Port:          5000,
			PasswordHash:  "", // Empty by default = no authentication required
			PasswordSalt:  "",
			SessionSecret: generateRandomHex(32),
		},
	}
	if err := m.Load(); err != nil {
		if os.IsNotExist(err) {
			if saveErr := m.Save(); saveErr != nil {
				return m, fmt.Errorf("could not create config file: %w", saveErr)
			}
			return m, nil
		}
		return nil, err
	}
	changed := false
	if m.cfg.SessionSecret == "" {
		m.cfg.SessionSecret = generateRandomHex(32)
		changed = true
	}
	if m.cfg.Port <= 0 || m.cfg.Port > 65535 {
		m.cfg.Port = 5000
	}
	if changed {
		if err := m.Save(); err != nil {
			return m, fmt.Errorf("could not update config file: %w", err)
		}
	}
	return m, nil
}

func (m *Manager) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var loaded AppConfig
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("invalid JSON in %s: %w", m.path, err)
	}
	m.cfg = loaded
	return nil
}

func (m *Manager) Save() error {
	m.mu.RLock()
	data, err := json.MarshalIndent(m.cfg, "", "  ")
	m.mu.RUnlock()
	if err != nil {
		return err
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(m.path, data, 0600); err != nil {
		return err
	}
	// The file holds the password hash and session secret: always keep it root-only.
	return os.Chmod(m.path, 0600)
}

func (m *Manager) IsAuthEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.PasswordHash != ""
}

func (m *Manager) GetPort() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cfg.Port <= 0 {
		return 5000
	}
	return m.cfg.Port
}

func (m *Manager) SetPort(port int) error {
	m.mu.Lock()
	m.cfg.Port = port
	m.mu.Unlock()
	return m.Save()
}

func (m *Manager) SetPassword(newPassword string) error {
	m.mu.Lock()
	if newPassword == "" {
		m.cfg.PasswordHash = ""
		m.cfg.PasswordSalt = ""
	} else {
		salt := generateRandomHex(16)
		m.cfg.PasswordSalt = salt
		m.cfg.PasswordHash = hashPassword(newPassword, salt)
	}
	// Rotate session secret when password changes (invalidates every existing session)
	m.cfg.SessionSecret = generateRandomHex(32)
	m.mu.Unlock()
	return m.Save()
}

// VerifyPassword checks password against the stored hash. Hashes created by older
// versions (single unsalted-iteration SHA-256) are still accepted and are upgraded
// to PBKDF2 on the first successful login.
func (m *Manager) VerifyPassword(password string) bool {
	m.mu.RLock()
	storedHash := m.cfg.PasswordHash
	salt := m.cfg.PasswordSalt
	m.mu.RUnlock()

	if storedHash == "" {
		return true
	}

	if strings.HasPrefix(storedHash, pbkdf2Prefix+"$") {
		parts := strings.Split(storedHash, "$")
		if len(parts) != 3 {
			return false
		}
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter < 1 {
			return false
		}
		expected := hex.EncodeToString(pbkdf2SHA256([]byte(password), []byte(salt), iter, pbkdf2KeyLen))
		return subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expected)) == 1
	}

	// Legacy format: hex(sha256(salt + ":" + password))
	legacy := legacyHashPassword(password, salt)
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(legacy)) != 1 {
		return false
	}
	m.mu.Lock()
	if m.cfg.PasswordHash == storedHash {
		newSalt := generateRandomHex(16)
		m.cfg.PasswordSalt = newSalt
		m.cfg.PasswordHash = hashPassword(password, newSalt)
	}
	m.mu.Unlock()
	_ = m.Save()
	return true
}

// CreateSessionToken returns a signed session token that expires after SessionLifetime.
// Format: <unix-expiry>.<hex hmac>. The MAC covers the password hash, so changing or
// removing the password invalidates all outstanding tokens.
func (m *Manager) CreateSessionToken() string {
	expiry := time.Now().Add(SessionLifetime).Unix()
	m.mu.RLock()
	defer m.mu.RUnlock()
	return strconv.FormatInt(expiry, 10) + "." + m.sessionMAC(expiry)
}

func (m *Manager) sessionMAC(expiry int64) string {
	mac := hmac.New(sha256.New, []byte(m.cfg.SessionSecret))
	mac.Write([]byte("smb-gui-session:" + strconv.FormatInt(expiry, 10) + ":" + m.cfg.PasswordHash))
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *Manager) VerifySessionToken(token string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cfg.PasswordHash == "" {
		return true
	}
	dot := strings.IndexByte(token, '.')
	if dot <= 0 {
		return false
	}
	expiry, err := strconv.ParseInt(token[:dot], 10, 64)
	if err != nil || time.Now().Unix() > expiry {
		return false
	}
	expected := m.sessionMAC(expiry)
	return subtle.ConstantTimeCompare([]byte(token[dot+1:]), []byte(expected)) == 1
}

func hashPassword(password, salt string) string {
	dk := pbkdf2SHA256([]byte(password), []byte(salt), pbkdf2Iterations, pbkdf2KeyLen)
	return fmt.Sprintf("%s$%d$%s", pbkdf2Prefix, pbkdf2Iterations, hex.EncodeToString(dk))
}

func legacyHashPassword(password, salt string) string {
	h := sha256.New()
	h.Write([]byte(salt + ":" + password))
	return hex.EncodeToString(h.Sum(nil))
}

// pbkdf2SHA256 implements PBKDF2 (RFC 8018) with HMAC-SHA256 using only the
// standard library, so the module keeps zero external dependencies.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:4])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

func generateRandomHex(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		// Never fall back to a predictable secret: anyone could forge session tokens.
		panic("smb-gui: system random number generator unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}
