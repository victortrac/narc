package watchlist

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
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
	sentinel := filepath.Join(home, ".narc_test_sentinel")
	f, err := os.Create(sentinel)
	if err != nil {
		t.Fatalf("create sentinel: %v", err)
	}
	f.Close()

	m := NewManager(home)
	entries, err := m.ResolveGlobs([]string{"~/.narc_test_sentinel"})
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

func TestResolveGlobsIgnoresDirectories(t *testing.T) {
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	subDir := filepath.Join(sshDir, "subdir")
	if err := os.MkdirAll(subDir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	keyPath := filepath.Join(subDir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("secret"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	m := NewManager("")
	entries, err := m.ResolveGlobs([]string{filepath.Join(sshDir, "**")})
	if err != nil {
		t.Fatalf("ResolveGlobs: %v", err)
	}
	if len(entries) != 1 || entries[0].Path != keyPath {
		t.Fatalf("expected only regular file %q, got %+v", keyPath, entries)
	}
}

func TestResolveSinglePath(t *testing.T) {
	home := t.TempDir()
	filePath := filepath.Join(home, "secret.txt")
	if err := os.WriteFile(filePath, []byte("token"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	subDir := filepath.Join(home, "dir")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	m := NewManager(home)
	entry, ok := m.ResolveSinglePath("~/secret.txt")
	if !ok {
		t.Fatal("expected ResolveSinglePath to resolve regular file")
	}
	if entry.Path != filePath || entry.Inode == 0 {
		t.Fatalf("unexpected entry: %+v", entry)
	}

	if _, ok := m.ResolveSinglePath("~/dir"); ok {
		t.Fatal("expected ResolveSinglePath to ignore directory")
	}
	if _, ok := m.ResolveSinglePath("~/missing"); ok {
		t.Fatal("expected ResolveSinglePath to return false for missing file")
	}
}

func TestSetSkipDirsPrunesButAllowsExplicitPrefix(t *testing.T) {
	home := t.TempDir()
	// Should be skipped during ~/**/.env:
	for _, skipped := range []string{
		filepath.Join(home, "proj", "node_modules", "pkg", ".env"),
		filepath.Join(home, "repo", ".git", ".env"),
		filepath.Join(home, ".cargo", "registry", "src", ".env"),
		filepath.Join(home, ".cache", "pip", ".env"),
	} {
		if err := os.MkdirAll(filepath.Dir(skipped), 0755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", skipped, err)
		}
		if err := os.WriteFile(skipped, []byte("SKIP=1"), 0600); err != nil {
			t.Fatalf("WriteFile(%s): %v", skipped, err)
		}
	}

	// Should be found by ~/**/.env:
	keptEnv := filepath.Join(home, "proj", ".env")
	if err := os.WriteFile(keptEnv, []byte("KEEP=1"), 0600); err != nil {
		t.Fatalf("WriteFile(keptEnv): %v", err)
	}

	// Should be found even though .cache is in skipDirs, because pattern explicitly targets inside .cache:
	hfToken := filepath.Join(home, ".cache", "huggingface", "token")
	if err := os.MkdirAll(filepath.Dir(hfToken), 0755); err != nil {
		t.Fatalf("MkdirAll(hfToken): %v", err)
	}
	if err := os.WriteFile(hfToken, []byte("hf_abc"), 0600); err != nil {
		t.Fatalf("WriteFile(hfToken): %v", err)
	}

	m := NewManager(home)
	m.SetSkipDirs([]string{".git", "node_modules", ".cache", ".cargo/registry"})

	entries, err := m.ResolveGlobs([]string{
		"~/**/.env",
		"~/.cache/huggingface/**",
	})
	if err != nil {
		t.Fatalf("ResolveGlobs: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries (keptEnv + hfToken), got %d: %+v", len(entries), entries)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Path] = true
	}
	if !got[keptEnv] || !got[hfToken] {
		t.Fatalf("unexpected resolved paths: %+v", got)
	}
}

func TestSplitPatterns(t *testing.T) {
	m := NewManager("/home/victor")
	patterns := []string{
		"~/.aws/credentials",
		"~/.config/solana/*.json",
		"~/.ssh/**",
		"~/.azure/**",
		"/etc/ssl/private/**",
		"~/**/.env",
		"~/**/*.tfvars",
		"/home/victor/**/.env",
		"**/*.tfvars",
		"/**/.env",
	}

	fast, background := m.SplitPatterns(patterns)
	wantFast := map[string]bool{
		"~/.aws/credentials":      true,
		"~/.config/solana/*.json": true,
		"~/.ssh/**":               true,
		"~/.azure/**":             true,
		"/etc/ssl/private/**":     true,
	}
	wantBg := map[string]bool{
		"~/**/.env":            true,
		"~/**/*.tfvars":        true,
		"/home/victor/**/.env": true,
		"**/*.tfvars":          true,
		"/**/.env":             true,
	}

	if len(fast) != len(wantFast) {
		t.Fatalf("fast = %v, want %d items", fast, len(wantFast))
	}
	for _, p := range fast {
		if !wantFast[p] {
			t.Errorf("unexpected fast pattern %q", p)
		}
	}
	if len(background) != len(wantBg) {
		t.Fatalf("background = %v, want %d items", background, len(wantBg))
	}
	for _, p := range background {
		if !wantBg[p] {
			t.Errorf("unexpected background pattern %q", p)
		}
	}
}

func TestResolveGlobsStreamBatchesAndCancellation(t *testing.T) {
	home := t.TempDir()
	for i := 0; i < 5; i++ {
		dir := filepath.Join(home, "p"+string(rune('a'+i)))
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("A=1"), 0600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}

	m := NewManager(home)
	var batches [][]InodeEntry
	err := m.ResolveGlobsStream(context.Background(), []string{"~/**/.env"}, 2, func(batch []InodeEntry) error {
		copied := make([]InodeEntry, len(batch))
		copy(copied, batch)
		batches = append(batches, copied)
		return nil
	})
	if err != nil {
		t.Fatalf("ResolveGlobsStream: %v", err)
	}
	if len(batches) != 3 {
		t.Fatalf("expected 3 batches (2,2,1), got %d", len(batches))
	}

	// Context cancellation stops walk cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	count := 0
	err = m.ResolveGlobsStream(ctx, []string{"~/**/.env"}, 1, func(batch []InodeEntry) error {
		count += len(batch)
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if count != 1 {
		t.Fatalf("expected stream to stop after 1 entry, got %d", count)
	}
}

func TestKernelDevFromStatAndMountDeviceEncoding(t *testing.T) {
	tests := []struct {
		name  string
		raw   string
		major uint32
		minor uint32
		want  uint32
	}{
		{name: "btrfs-anon", raw: "0:34", major: 0, minor: 34, want: 34},
		{name: "high-minor-anon", raw: "0:300", major: 0, minor: 300, want: 300},
		{name: "ext4-sda1", raw: "8:1", major: 8, minor: 1, want: (8 << 20) | 1},
		{name: "nvme0n1p2", raw: "259:2", major: 259, minor: 2, want: (259 << 20) | 2},
		{name: "lvm-dm0", raw: "253:0", major: 253, minor: 0, want: (253 << 20) | 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotMount, err := mountDevice(tt.raw)
			if err != nil {
				t.Fatalf("mountDevice(%q) error: %v", tt.raw, err)
			}
			if gotMount != tt.want {
				t.Fatalf("mountDevice(%q) = %#x (%d), want %#x (%d)", tt.raw, gotMount, gotMount, tt.want, tt.want)
			}

			statDev := unix.Mkdev(tt.major, tt.minor)
			gotStat := KernelDevFromStat(statDev)
			if gotStat != tt.want {
				t.Fatalf("KernelDevFromStat(Mkdev(%d,%d)) = %#x, want %#x", tt.major, tt.minor, gotStat, tt.want)
			}
		})
	}

	if _, err := mountDevice("4096:0"); err == nil {
		t.Fatal("expected out-of-bounds major 4096 to fail")
	}
	if _, err := mountDevice("0:1048576"); err == nil {
		t.Fatal("expected out-of-bounds minor 1048576 to fail")
	}

	mountinfo := "" +
		"22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n" +
		"45 22 259:2 / /home rw,relatime - xfs /dev/nvme0n1p2 rw\n" +
		"46 22 253:0 / /var rw,relatime - ext4 /dev/mapper/vg-var rw\n"

	if dev, err := kernelDeviceFromMountInfo("/etc/shadow", mountinfo); err != nil || dev != (8<<20)|1 {
		t.Fatalf("ext4 root dev = (%#x, %v), want %#x", dev, err, (8<<20)|1)
	}
	if dev, err := kernelDeviceFromMountInfo("/home/alice/.ssh/id_rsa", mountinfo); err != nil || dev != (259<<20)|2 {
		t.Fatalf("nvme /home dev = (%#x, %v), want %#x", dev, err, (259<<20)|2)
	}
	if dev, err := kernelDeviceFromMountInfo("/var/secrets/token", mountinfo); err != nil || dev != (253<<20)|0 {
		t.Fatalf("lvm /var dev = (%#x, %v), want %#x", dev, err, (253<<20)|0)
	}
}

func TestKernelDeviceFromMountInfoOvermountPicksTopMount(t *testing.T) {
	mountinfo := "" +
		"22 1 8:1 / /mnt/data rw - ext4 /dev/sda1 rw\n" +
		"99 22 259:2 / /mnt/data rw - ext4 /dev/nvme0n1p2 rw\n"

	dev, err := kernelDeviceFromMountInfo("/mnt/data/secret.key", mountinfo)
	if err != nil {
		t.Fatalf("kernelDeviceFromMountInfo() error: %v", err)
	}
	want := uint32((259 << 20) | 2)
	if dev != want {
		t.Fatalf("overmount dev = %#x, want top mount %#x", dev, want)
	}
}

func TestResolveGlobsBraceExpansion(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"tls.key", "cert.pem", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0600); err != nil {
			t.Fatalf("WriteFile(%s): %v", name, err)
		}
	}

	m := NewManager("")
	entries, err := m.ResolveGlobs([]string{filepath.Join(dir, "*.{key,pem}")})
	if err != nil {
		t.Fatalf("ResolveGlobs error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries for brace glob, got %d: %+v", len(entries), entries)
	}
}

func TestResolveGlobsFollowsSymlinkedSubdirsAndBreaksCycles(t *testing.T) {
	root := t.TempDir()
	external := t.TempDir()
	secretFile := filepath.Join(external, ".env")
	if err := os.WriteFile(secretFile, []byte("SECRET=1"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := os.Symlink(external, filepath.Join(root, "linked")); err != nil {
		t.Fatalf("Symlink(external): %v", err)
	}
	// Create a symlink cycle back to root and self.
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Fatalf("Symlink(loop): %v", err)
	}
	if err := os.Symlink(root, filepath.Join(external, "back_to_root")); err != nil {
		t.Fatalf("Symlink(back_to_root): %v", err)
	}

	m := NewManager("")
	entries, err := m.ResolveGlobs([]string{root + "//**/.env"})
	if err != nil {
		t.Fatalf("ResolveGlobs error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry through symlinked subdir (without infinite cycle), got %d: %+v", len(entries), entries)
	}
	wantLogical := filepath.Join(root, "linked", ".env")
	if entries[0].Path != wantLogical {
		t.Fatalf("resolved path = %q, want %q", entries[0].Path, wantLogical)
	}
}

func TestManagerResolvePathsBatch(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "a.txt")
	f2 := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(f1, []byte("a"), 0600); err != nil {
		t.Fatalf("WriteFile(f1): %v", err)
	}
	if err := os.WriteFile(f2, []byte("b"), 0600); err != nil {
		t.Fatalf("WriteFile(f2): %v", err)
	}

	m := NewManager(dir)
	entries := m.ResolvePaths([]string{f1, f2, f1, filepath.Join(dir, "missing.txt")})
	if len(entries) != 2 {
		t.Fatalf("ResolvePaths() len = %d, want 2: %+v", len(entries), entries)
	}
}
