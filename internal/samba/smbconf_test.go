package samba

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveShareRejectsConfigInjection(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "smb.conf")
	shareDir := filepath.Join(dir, "data")

	injections := []Share{
		{Name: "a", Path: shareDir, Comment: "hi\n[evil]\n   root preexec = /bin/sh -c id"},
		{Name: "b", Path: shareDir, ValidUsers: "bob\r\n   root preexec = id"},
		{Name: "c", Path: shareDir, ForceUser: "root\nwritable = yes"},
		{Name: "d", Path: shareDir, Comment: "continued \\"},
		{Name: "e", Path: shareDir + "\n[x]"},
		{Name: "f", Path: shareDir, CreateMask: "0775\n[x]"},
		{Name: "g", Path: shareDir, MaxConnections: "5; rm"},
	}
	for _, sh := range injections {
		if err := SaveShare(conf, "", sh, true); err == nil {
			t.Errorf("share %q: expected injection to be rejected", sh.Name)
		}
	}
	if data, err := os.ReadFile(conf); err == nil && strings.Contains(string(data), "preexec") {
		t.Fatalf("injected directive written to smb.conf:\n%s", data)
	}
}

func TestSaveGlobalSettingsRejectsInjection(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "smb.conf")
	gs := GlobalSettings{Workgroup: "WG", ServerString: "srv\n[evil]\n   path = /"}
	if err := SaveGlobalSettings(conf, gs); err == nil {
		t.Fatal("expected newline in server string to be rejected")
	}
}

func TestValidateSharePath(t *testing.T) {
	bad := []string{"/", "//", "/etc", "/etc/samba", "/root", "/root/x", "/proc/1", "/var/lib/samba/private", "relative/path"}
	for _, p := range bad {
		if err := ValidateSharePath(p); err == nil {
			t.Errorf("path %q should be rejected", p)
		}
	}
	good := []string{"/srv/samba/media", "/mnt/data", "/home/alice/share"}
	for _, p := range good {
		if err := ValidateSharePath(p); err != nil {
			t.Errorf("path %q should be accepted: %v", p, err)
		}
	}
}

func TestSaveShareRoundTripPreservesExtras(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "smb.conf")
	shareDir := filepath.Join(dir, "media")
	if err := os.MkdirAll(shareDir, 0755); err != nil {
		t.Fatal(err)
	}
	initial := "[global]\n   workgroup = WG\n   security = ads\n\n[media]\n   path = " + shareDir + "\n   vfs objects = recycle\n"
	if err := os.WriteFile(conf, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}
	sh := Share{Name: "media", Path: shareDir, Comment: "Movies", Browseable: true}
	if err := SaveShare(conf, "media", sh, false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(conf)
	out := string(data)
	for _, want := range []string{"vfs objects = recycle", "security = ads", "comment = Movies"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
