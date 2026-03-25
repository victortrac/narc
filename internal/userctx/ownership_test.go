package userctx

import (
	"errors"
	"os/user"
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
