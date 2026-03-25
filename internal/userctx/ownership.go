package userctx

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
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

// EnsureDirOwned creates dir if needed and aligns the final directory owner.
func EnsureDirOwned(path string, mode os.FileMode) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	uid, gid := RealOwnership()
	if shouldChown(os.Geteuid(), os.Getegid(), uid, gid) {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// WriteFileOwned writes data and aligns the file owner with the invoking user.
func WriteFileOwned(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	uid, gid := RealOwnership()
	if shouldChown(os.Geteuid(), os.Getegid(), uid, gid) {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// WriteFileOwnedAtomic writes data via a temp file and renames it into place.
func WriteFileOwnedAtomic(path string, data []byte, mode os.FileMode, tempPattern string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	uid, gid := RealOwnership()
	if shouldChown(os.Geteuid(), os.Getegid(), uid, gid) {
		if err := os.Chown(tmpPath, uid, gid); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if shouldChown(os.Geteuid(), os.Getegid(), uid, gid) {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return nil
}
