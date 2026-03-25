package watchlist

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKernelDeviceFromMountInfoUsesMountDevice(t *testing.T) {
	mountinfo := "843 814 0:34 /@home /home ro,nosuid,nodev,noatime master:107 - btrfs /dev/mapper/cryptroot rw,compress=zstd:1,ssd,discard=async,space_cache=v2,subvolid=257,subvol=/@home\n"

	dev, err := kernelDeviceFromMountInfo("/home/victor/.ssh/id_ed25519.pub", mountinfo)
	if err != nil {
		t.Fatalf("kernelDeviceFromMountInfo() error: %v", err)
	}
	if dev != 34 {
		t.Fatalf("kernelDeviceFromMountInfo() = %d, want 34", dev)
	}
}

func TestKernelDeviceFromMountInfoPrefersDeepestMount(t *testing.T) {
	mountinfo := "" +
		"843 814 0:34 /@home /home ro,nosuid,nodev,noatime master:107 - btrfs /dev/mapper/cryptroot rw,subvol=/@home\n" +
		"901 843 0:41 /ssh /home/victor/.ssh rw,nosuid,nodev,noatime - tmpfs tmpfs rw\n"

	dev, err := kernelDeviceFromMountInfo("/home/victor/.ssh/id_ed25519.pub", mountinfo)
	if err != nil {
		t.Fatalf("kernelDeviceFromMountInfo() error: %v", err)
	}
	if dev != 41 {
		t.Fatalf("kernelDeviceFromMountInfo() = %d, want 41", dev)
	}
}

func TestResolveGlobsFindsFiles(t *testing.T) {
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	if err := os.Mkdir(sshDir, 0700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	for _, name := range []string{"id_rsa", "id_ed25519"} {
		f, err := os.Create(filepath.Join(sshDir, name))
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		f.Close()
	}

	m := NewManager("")
	entries, err := m.ResolveGlobs([]string{filepath.Join(dir, ".ssh", "*")})
	if err != nil {
		t.Fatalf("ResolveGlobs error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
}

func TestResolveGlobsReturnInodeInfo(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "testfile"))
	if err != nil {
		t.Fatalf("create testfile: %v", err)
	}
	f.Close()

	m := NewManager("")
	entries, err := m.ResolveGlobs([]string{filepath.Join(dir, "testfile")})
	if err != nil {
		t.Fatalf("ResolveGlobs error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}

	e := entries[0]
	if e.Inode == 0 {
		t.Error("expected non-zero Inode")
	}
	if e.Dev == 0 {
		t.Error("expected non-zero Dev")
	}
	if e.Path != filepath.Join(dir, "testfile") {
		t.Errorf("expected path %q, got %q", filepath.Join(dir, "testfile"), e.Path)
	}
}

func TestResolveGlobsExpandsTilde(t *testing.T) {
	home := t.TempDir()
	sentinel := filepath.Join(home, ".auditor_test_sentinel")
	f, err := os.Create(sentinel)
	if err != nil {
		t.Fatalf("create sentinel: %v", err)
	}
	f.Close()

	m := NewManager(home)
	entries, err := m.ResolveGlobs([]string{"~/.auditor_test_sentinel"})
	if err != nil {
		t.Fatalf("ResolveGlobs error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
}

func TestResolveGlobsDoubleStarRecursive(t *testing.T) {
	dir := t.TempDir()
	// Create nested structure: dir/a/.env and dir/a/b/.env
	os.MkdirAll(filepath.Join(dir, "a", "b"), 0755)
	os.WriteFile(filepath.Join(dir, "a", ".env"), []byte("X=1"), 0600)
	os.WriteFile(filepath.Join(dir, "a", "b", ".env"), []byte("Y=2"), 0600)

	m := NewManager("")
	entries, err := m.ResolveGlobs([]string{filepath.Join(dir, "**/.env")})
	if err != nil {
		t.Fatalf("ResolveGlobs error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries from ** glob, got %d", len(entries))
	}
}

func TestResolveGlobsDoubleStarFromHomeDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "nested", "config.tfvars")
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		t.Fatalf("MkdirAll() error: %v", err)
	}
	if err := os.WriteFile(target, []byte("x=1"), 0600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	m := NewManager(dir)
	entries, err := m.ResolveGlobs([]string{"**/*.tfvars"})
	if err != nil {
		t.Fatalf("ResolveGlobs error: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected bare **/*.tfvars pattern to match under configured home directory")
	}
}

func TestResolveGlobsSkipsMissing(t *testing.T) {
	m := NewManager("")
	entries, err := m.ResolveGlobs([]string{"/nonexistent/path/that/does/not/exist/*"})
	if err != nil {
		t.Fatalf("expected no error for missing files, got: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(entries))
	}
}
