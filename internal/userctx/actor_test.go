package userctx

import (
	"errors"
	"os/user"
	"testing"
	"time"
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

func TestActorTTLCacheHitsAndExpires(t *testing.T) {
	cache := &actorTTLCache{
		ttl:     5 * time.Minute,
		entries: make(map[uint32]cachedActor),
	}
	lookups := 0
	lookup := func(uid string) (*user.User, error) {
		lookups++
		return &user.User{Uid: uid, Username: "victor"}, nil
	}

	t0 := time.Unix(1710000000, 0).UTC()
	a1 := cache.getOrLookup(1000, t0, lookup)
	a2 := cache.getOrLookup(1000, t0.Add(4*time.Minute), lookup)
	if lookups != 1 {
		t.Fatalf("expected 1 lookup within TTL, got %d", lookups)
	}
	if a1 != a2 || a1.Username != "victor" {
		t.Fatalf("unexpected cached actor: a1=%+v a2=%+v", a1, a2)
	}

	// After TTL expires, cache performs a fresh lookup.
	_ = cache.getOrLookup(1000, t0.Add(6*time.Minute), lookup)
	if lookups != 2 {
		t.Fatalf("expected 2 lookups after TTL expiry, got %d", lookups)
	}

	// Root bypasses lookup entirely.
	root := cache.getOrLookup(0, t0, lookup)
	if lookups != 2 || root.Username != "root" {
		t.Fatalf("expected root fast path without lookup, lookups=%d root=%+v", lookups, root)
	}
}

func TestActorTTLCacheBoundedSize(t *testing.T) {
	cache := &actorTTLCache{
		ttl:     5 * time.Minute,
		entries: make(map[uint32]cachedActor),
	}
	t0 := time.Unix(1710000000, 0).UTC()
	lookup := func(uid string) (*user.User, error) {
		return &user.User{Uid: uid, Username: "u" + uid}, nil
	}
	for uid := uint32(1); uid <= maxActorCacheEntries+10; uid++ {
		_ = cache.getOrLookup(uid, t0, lookup)
	}
	if len(cache.entries) > maxActorCacheEntries {
		t.Fatalf("actorTTLCache grew past max (%d): got %d", maxActorCacheEntries, len(cache.entries))
	}
}
