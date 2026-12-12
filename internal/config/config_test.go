package config

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPBKDF2SHA256Vector(t *testing.T) {
	// RFC 7914 section 11 test vector for PBKDF2-HMAC-SHA256.
	got := hex.EncodeToString(pbkdf2SHA256([]byte("passwd"), []byte("salt"), 1, 64))
	want := "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc" +
		"49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	if got != want {
		t.Fatalf("pbkdf2 mismatch:\n got %s\nwant %s", got, want)
	}
}

func TestPasswordAndSessionLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.IsAuthEnabled() {
		t.Fatal("auth should be disabled by default")
	}
	if err := m.SetPassword("s3cret"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.cfg.PasswordHash, pbkdf2Prefix+"$") {
		t.Fatalf("expected pbkdf2 hash, got %q", m.cfg.PasswordHash)
	}
	if m.VerifyPassword("wrong") {
		t.Fatal("wrong password accepted")
	}
	if !m.VerifyPassword("s3cret") {
		t.Fatal("correct password rejected")
	}

	tok := m.CreateSessionToken()
	if !m.VerifySessionToken(tok) {
		t.Fatal("fresh token rejected")
	}
	if m.VerifySessionToken(tok + "0") {
		t.Fatal("tampered token accepted")
	}
	// Expired token (validly signed) must be rejected.
	past := time.Now().Add(-time.Hour).Unix()
	expired := strconv.FormatInt(past, 10) + "." + m.sessionMAC(past)
	if m.VerifySessionToken(expired) {
		t.Fatal("expired token accepted")
	}
	// Changing the password invalidates old sessions.
	if err := m.SetPassword("other"); err != nil {
		t.Fatal(err)
	}
	if m.VerifySessionToken(tok) {
		t.Fatal("token survived password change")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("config perms = %o, want 600", perm)
	}
}

func TestLegacyHashUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	legacy := AppConfig{
		Port:          5000,
		PasswordSalt:  "abcd",
		PasswordHash:  legacyHashPassword("oldpass", "abcd"),
		SessionSecret: "secret",
	}
	data, _ := json.Marshal(legacy)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.VerifyPassword("nope") {
		t.Fatal("wrong password accepted")
	}
	if !m.VerifyPassword("oldpass") {
		t.Fatal("legacy password rejected")
	}
	if !strings.HasPrefix(m.cfg.PasswordHash, pbkdf2Prefix+"$") {
		t.Fatal("legacy hash was not upgraded")
	}
	m2, err := NewManager(path)
	if err != nil {
		t.Fatal(err)
	}
	if !m2.VerifyPassword("oldpass") {
		t.Fatal("upgraded hash not persisted correctly")
	}
}

func TestCorruptConfigFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(path)
	if err == nil || m != nil {
		t.Fatal("corrupt config must return an error, not a password-less manager")
	}
}
