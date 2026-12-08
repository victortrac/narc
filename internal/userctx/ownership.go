package userctx

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// RealOwnership returns the uid/gid that should own persisted state files.
func RealOwnership() (int, int) {
	return realOwnershipWith(os.Getenv, user.LookupId, user.Lookup, os.Geteuid, os.Getegid)
}

func realOwnershipWith(
	getenv func(string) string,
	lookupID func(string) (*user.User, error),
	lookupName func(string) (*user.User, error),
	euid func() int,
	egid func() int,
) (int, int) {
	if uid, ok := parseEnvInt(getenv("SUDO_UID")); ok {
		if gid, ok := parseEnvInt(getenv("SUDO_GID")); ok {
			return uid, gid
		}
		if lookupID != nil {
			if u, err := lookupID(strconv.Itoa(uid)); err == nil {
				if gid, err := strconv.Atoi(u.Gid); err == nil {
					return uid, gid
				}
			}
		}
	}

	if uid, ok := parseEnvInt(getenv("PKEXEC_UID")); ok {
		if lookupID != nil {
			if u, err := lookupID(strconv.Itoa(uid)); err == nil {
				if gid, err := strconv.Atoi(u.Gid); err == nil {
					return uid, gid
				}
			}
		}
	}

	for _, key := range []string{"DOAS_USER", "SUDO_USER"} {
		if name := getenv(key); name != "" && lookupName != nil {
			if u, err := lookupName(name); err == nil {
				uid, uidErr := strconv.Atoi(u.Uid)
				gid, gidErr := strconv.Atoi(u.Gid)
				if uidErr == nil && gidErr == nil {
					return uid, gid
				}
			}
		}
	}

	return euid(), egid()
}

func parseEnvInt(value string) (int, bool) {
	if value == "" {
		return 0, false
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return n, true
}

func shouldChown(euid, egid, uid, gid int) bool {
	return euid != uid || egid != gid
}

// EnsureDirOwned creates dir if needed and aligns the final directory owner
// using a file-descriptor chown on an O_NOFOLLOW directory handle to avoid
// symlink TOCTOU races.
func EnsureDirOwned(path string, mode os.FileMode) error {
	uid, gid := RealOwnership()
	return ensureDirOwnedWith(path, mode, uid, gid)
}

func ensureDirOwnedWith(path string, mode os.FileMode, uid, gid int) error {
	cleanPath := filepath.Clean(path)
	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to follow symlink directory %s", cleanPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if mode == 0 {
		mode = 0700
	}
	if err := os.MkdirAll(cleanPath, mode); err != nil {
		return err
	}

	dirFile, err := os.OpenFile(cleanPath, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dirFile.Close()

	if shouldChown(os.Geteuid(), os.Getegid(), uid, gid) {
		if err := dirFile.Chown(uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// WriteFileOwned atomically writes data via a temporary file with fd-based
// chmod/chown and aligns ownership with the invoking user without following
// symlinks at path.
func WriteFileOwned(path string, data []byte, mode os.FileMode) error {
	base := strings.ReplaceAll(filepath.Base(path), "*", "_")
	return WriteFileOwnedAtomic(path, data, mode, "."+base+"-*.tmp")
}

// WriteFileOwnedAtomic writes data via a temp file, applies fd-based chown and
// chmod before closing, and atomically renames it into place.
func WriteFileOwnedAtomic(path string, data []byte, mode os.FileMode, tempPattern string) error {
	uid, gid := RealOwnership()
	dir := filepath.Dir(path)
	if err := ensureDirOwnedWith(dir, 0700, uid, gid); err != nil {
		return err
	}
	if tempPattern == "" {
		tempPattern = ".narc-*.tmp"
	}

	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}

	if shouldChown(os.Geteuid(), os.Getegid(), uid, gid) {
		if err := tmp.Chown(uid, gid); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	renamed = true
	return nil
}
