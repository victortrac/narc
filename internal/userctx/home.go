package userctx

import (
	"os"
	"os/user"
)

// RealHomeDir returns the invoking user's home directory when the current
// process is running under a privilege-escalation wrapper like sudo or pkexec.
// If no original user can be identified, it falls back to the current process
// user's home directory.
func RealHomeDir() string {
	return realHomeDirWith(os.Getenv, user.LookupId, user.Lookup, func() string {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return os.TempDir()
		}
		return home
	})
}

func realHomeDirWith(
	getenv func(string) string,
	lookupID func(string) (*user.User, error),
	lookupName func(string) (*user.User, error),
	fallback func() string,
) string {
	for _, key := range []string{"SUDO_UID", "PKEXEC_UID"} {
		if uid := getenv(key); uid != "" {
			if u, err := lookupID(uid); err == nil && u.HomeDir != "" {
				return u.HomeDir
			}
		}
	}

	for _, key := range []string{"SUDO_USER", "DOAS_USER"} {
		if name := getenv(key); name != "" {
			if u, err := lookupName(name); err == nil && u.HomeDir != "" {
				return u.HomeDir
			}
		}
	}

	return fallback()
}
