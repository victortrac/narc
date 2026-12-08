package userctx

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestRealOwnershipWithSudoIDs(t *testing.T) {
	getenv := func(key string) string {
		switch key {
		case "SUDO_UID":
			return "1000"
		case "SUDO_GID":
			return "1001"
		default:
			return ""
		}
	}

	uid, gid := realOwnershipWith(getenv, nil, nil, func() int { return 0 }, func() int { return 0 })
	if uid != 1000 || gid != 1001 {
		t.Fatalf("realOwnershipWith() = (%d,%d), want (1000,1001)", uid, gid)
	}
}

func TestRealOwnershipWithDoasUserFallsBackToLookup(t *testing.T) {
	getenv := func(key string) string {
		switch key {
		case "DOAS_USER":
			return "victor"
		default:
			return ""
		}
	}
	lookupID := func(string) (*user.User, error) {
		return nil, errors.New("unexpected")
	}
	lookupName := func(name string) (*user.User, error) {
		if name != "victor" {
			t.Fatalf("unexpected name lookup: %s", name)
		}
		return &user.User{Uid: "1000", Gid: "1001", Username: "victor"}, nil
	}

	uid, gid := realOwnershipWith(getenv, lookupID, lookupName, func() int { return 0 }, func() int { return 0 })
	if uid != 1000 || gid != 1001 {
		t.Fatalf("realOwnershipWith() = (%d,%d), want (1000,1001)", uid, gid)
	}
}

func TestShouldChownSkipsCurrentOwner(t *testing.T) {
	if shouldChown(1000, 1000, 1000, 1000) {
		t.Fatal("expected shouldChown to skip matching effective user")
	}
	if !shouldChown(0, 0, 1000, 1000) {
		t.Fatal("expected shouldChown to require chown for sudo-owned files")
	}
}

func TestEnsureDirOwnedRejectsSymlink(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatalf("Mkdir() error: %v", err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("Symlink() error: %v", err)
	}

	if err := EnsureDirOwned(linkDir, 0700); err == nil {
		t.Fatal("EnsureDirOwned() succeeded on symlink directory, want error")
	}
}

func TestEnsureDirOwnedCreatesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "state")
	if err := EnsureDirOwned(dir, 0700); err != nil {
		t.Fatalf("EnsureDirOwned() error: %v", err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat() error: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("expected %s to be a directory", dir)
	}
	if got := info.Mode().Perm(); got != 0700 {
		t.Fatalf("dir perm = %04o, want 0700", got)
	}
}

func TestWriteFileOwnedCreates0700ParentAndReplacesSymlinkAtomically(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0600); err != nil {
		t.Fatalf("WriteFile(victim) error: %v", err)
	}

	nestedDir := filepath.Join(base, "cfg")
	target := filepath.Join(nestedDir, "config.json")
	if err := WriteFileOwned(target, []byte(`{"port":8844}`), 0600); err != nil {
		t.Fatalf("WriteFileOwned() error: %v", err)
	}

	dirInfo, err := os.Stat(nestedDir)
	if err != nil {
		t.Fatalf("Stat(nestedDir) error: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("parent dir perm = %04o, want 0700", got)
	}

	fileInfo, err := os.Stat(target)
	if err != nil {
		t.Fatalf("Stat(target) error: %v", err)
	}
	if got := fileInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("file perm = %04o, want 0600", got)
	}

	// Replace target with a symlink pointing to victim and write again.
	if err := os.Remove(target); err != nil {
		t.Fatalf("Remove(target) error: %v", err)
	}
	if err := os.Symlink(victim, target); err != nil {
		t.Fatalf("Symlink() error: %v", err)
	}

	if err := WriteFileOwned(target, []byte(`{"port":9999}`), 0600); err != nil {
		t.Fatalf("WriteFileOwned() over symlink error: %v", err)
	}

	// Victim must remain untouched.
	victimData, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("ReadFile(victim) error: %v", err)
	}
	if string(victimData) != "untouched" {
		t.Fatalf("symlink victim was modified: got %q, want %q", string(victimData), "untouched")
	}

	// Target must now be a regular file, not a symlink.
	linfo, err := os.Lstat(target)
	if err != nil {
		t.Fatalf("Lstat(target) error: %v", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		t.Fatal("expected target symlink to be atomically replaced by regular file")
	}
	targetData, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile(target) error: %v", err)
	}
	if string(targetData) != `{"port":9999}` {
		t.Fatalf("target content = %q, want %q", string(targetData), `{"port":9999}`)
	}
}

func TestWriteFileOwnedAtomicRejectsSymlinkParentDir(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatalf("Mkdir() error: %v", err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("Symlink() error: %v", err)
	}

	err := WriteFileOwnedAtomic(filepath.Join(linkDir, "state.json"), []byte("{}"), 0600, ".state-*.tmp")
	if err == nil {
		t.Fatal("WriteFileOwnedAtomic() succeeded inside symlinked parent dir, want error")
	}
}
