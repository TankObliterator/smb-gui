package mounts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildMountOptionsRejectsFstabInjection(t *testing.T) {
	credDir := t.TempDir()
	cases := []SambaMount{
		{SmbVersion: "3.0 0 0\n/dev/sda1 / ext4 defaults"},
		{SmbVersion: "3.0,uid=0"},
		{UID: "1000\n//evil/x /etc cifs guest 0 0"},
		{GID: "100 0"},
		{ExtraOptions: "iocharset=utf8,bad opt"},
		{ExtraOptions: "password=hunter2"},
		{ExtraOptions: "#comment"},
	}
	for i, m := range cases {
		m.Guest = true
		if opts, err := buildMountOptions(m, credDir); err == nil {
			t.Errorf("case %d: expected error, got options %q", i, opts)
		}
	}

	ok := SambaMount{Guest: true, SmbVersion: "3.1.1", UID: "1000", GID: "media", ExtraOptions: "iocharset=utf8, file_mode=0775"}
	opts, err := buildMountOptions(ok, credDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"vers=3.1.1", "uid=1000", "gid=media", "iocharset=utf8", "file_mode=0775", "guest"} {
		if !strings.Contains(opts, want) {
			t.Errorf("options %q missing %q", opts, want)
		}
	}
}

func TestSmbclientProtocol(t *testing.T) {
	cases := map[string]string{
		"":      "",
		"3.1.1": "SMB3_11",
		"3.0":   "SMB3_00",
		"3.02":  "SMB3_02",
		"2.1":   "SMB2_10",
		"2.0":   "SMB2_02",
		"1.0":   "NT1",
	}
	for in, want := range cases {
		if got := smbclientProtocol(in); got != want {
			t.Errorf("smbclientProtocol(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateRemoteUNCNormalizes(t *testing.T) {
	cases := map[string]string{
		`\\nas\media`:        "//nas/media",
		"smb://nas/media":    "//nas/media",
		"SMB://10.0.0.5/b/c": "//10.0.0.5/b/c",
		"//nas/media":        "//nas/media",
	}
	for in, want := range cases {
		got, err := ValidateRemoteUNC(in)
		if err != nil || got != want {
			t.Errorf("ValidateRemoteUNC(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"nas/media", "//nas", "//nas/my share"} {
		if _, err := ValidateRemoteUNC(bad); err == nil {
			t.Errorf("ValidateRemoteUNC(%q) should fail", bad)
		}
	}
}

func TestTestMountConnectionRejectsTraversal(t *testing.T) {
	if _, err := TestMountConnection("//host/share", t.TempDir(), "../../etc/shadow", ""); err == nil {
		t.Fatal("expected traversal in mount user to be rejected")
	}
}

func TestSaveMountDuplicateAndEdit(t *testing.T) {
	dir := t.TempDir()
	fstab := filepath.Join(dir, "fstab")
	mpA := filepath.Join(dir, "a")
	mpB := filepath.Join(dir, "b")
	initial := "UUID=1234 / ext4 defaults 0 1\n" +
		"//srv/one " + mpA + " cifs guest,_netdev,nofail,x-systemd.automount,x-systemd.mount-timeout=10s 0 0\n" +
		"//srv/two " + mpB + " cifs guest,_netdev,nofail,x-systemd.automount,x-systemd.mount-timeout=10s 0 0\n"
	if err := os.WriteFile(fstab, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}

	// New mount on an existing mount point is refused.
	if _, err := SaveMount(fstab, dir, "", SambaMount{RemotePath: "//srv/three", MountPoint: mpA, Guest: true}, false); err == nil {
		t.Fatal("expected duplicate mount point to be rejected")
	}
	// Editing mount A to use mount point B (already used) is refused.
	if _, err := SaveMount(fstab, dir, mpA, SambaMount{RemotePath: "//srv/one", MountPoint: mpB, Guest: true}, false); err == nil {
		t.Fatal("expected edit onto another entry's mount point to be rejected")
	}
	// A normal in-place edit works and keeps other lines intact.
	if _, err := SaveMount(fstab, dir, mpA, SambaMount{RemotePath: "//srv/uno", MountPoint: mpA, Guest: true, ReadOnly: true}, false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(fstab)
	out := string(data)
	if !strings.Contains(out, "//srv/uno") || strings.Contains(out, "//srv/one") || !strings.Contains(out, "UUID=1234") || !strings.Contains(out, "//srv/two") {
		t.Fatalf("unexpected fstab after edit:\n%s", out)
	}
	if strings.Count(out, mpA+"\t") != 1 {
		t.Fatalf("expected exactly one entry for %s:\n%s", mpA, out)
	}
}
