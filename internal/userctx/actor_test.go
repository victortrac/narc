package userctx

import (
	"errors"
	"os/user"
	"testing"
)

func TestActorForUIDWithRoot(t *testing.T) {
	actor := actorForUIDWith(0, nil)

	if actor.Username != "root" || actor.UserKind != "root" {
		t.Fatalf("actor = %+v, want root actor", actor)
	}
}

func TestActorForUIDWithLoginUser(t *testing.T) {
	actor := actorForUIDWith(1000, func(uid string) (*user.User, error) {
		if uid != "1000" {
			t.Fatalf("unexpected uid lookup: %s", uid)
		}
		return &user.User{Uid: uid, Username: "victor"}, nil
	})

	if actor.Username != "victor" || actor.UserKind != "login" {
		t.Fatalf("actor = %+v, want login actor", actor)
	}
}

func TestActorForUIDWithUnknownSystemUser(t *testing.T) {
	actor := actorForUIDWith(42, func(string) (*user.User, error) {
		return nil, errors.New("missing user")
	})

	if actor.Username != "42" || actor.UserKind != "system" {
		t.Fatalf("actor = %+v, want numeric system actor", actor)
	}
}
