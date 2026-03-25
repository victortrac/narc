package userctx

import (
	"errors"
	"os/user"
	"testing"
)

func TestRealHomeDirWithPrefersSudoUID(t *testing.T) {
	getenv := func(key string) string {
		switch key {
		case "SUDO_UID":
			return "1000"
		case "HOME":
			return "/root"
		default:
			return ""
		}
	}

	lookupID := func(uid string) (*user.User, error) {
		if uid == "1000" {
			return &user.User{Uid: uid, HomeDir: "/home/victor"}, nil
		}
		return nil, errors.New("unknown uid")
	}

	lookupName := func(string) (*user.User, error) {
		return nil, errors.New("unexpected lookup")
	}

	fallback := func() string { return "/root" }

	got := realHomeDirWith(getenv, lookupID, lookupName, fallback)
	if got != "/home/victor" {
		t.Fatalf("realHomeDirWith() = %q, want %q", got, "/home/victor")
	}
}

func TestRealHomeDirWithFallsBackToSudoUser(t *testing.T) {
	getenv := func(key string) string {
		switch key {
		case "SUDO_USER":
			return "victor"
		case "HOME":
			return "/root"
		default:
			return ""
		}
	}

	lookupID := func(string) (*user.User, error) {
		return nil, errors.New("unexpected lookup")
	}

	lookupName := func(name string) (*user.User, error) {
		if name == "victor" {
			return &user.User{Username: name, HomeDir: "/home/victor"}, nil
		}
		return nil, errors.New("unknown user")
	}

	fallback := func() string { return "/root" }

	got := realHomeDirWith(getenv, lookupID, lookupName, fallback)
	if got != "/home/victor" {
		t.Fatalf("realHomeDirWith() = %q, want %q", got, "/home/victor")
	}
}

func TestRealHomeDirWithFallsBackWhenEscalationEnvMissing(t *testing.T) {
	getenv := func(string) string { return "" }

	lookupID := func(string) (*user.User, error) {
		return nil, errors.New("unexpected lookup")
	}

	lookupName := func(string) (*user.User, error) {
		return nil, errors.New("unexpected lookup")
	}

	fallback := func() string { return "/home/current" }

	got := realHomeDirWith(getenv, lookupID, lookupName, fallback)
	if got != "/home/current" {
		t.Fatalf("realHomeDirWith() = %q, want %q", got, "/home/current")
	}
}
