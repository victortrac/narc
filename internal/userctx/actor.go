package userctx

import (
	"os/user"
	"strconv"
	"sync"
	"time"
)

const (
	actorCacheTTL        = 5 * time.Minute
	maxActorCacheEntries = 4096
)

// Actor describes the user identity attached to a process.
type Actor struct {
	UID      uint32
	Username string
	UserKind string
}

type cachedActor struct {
	actor     Actor
	expiresAt time.Time
}

type actorTTLCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	entries map[uint32]cachedActor
}

var defaultActorCache = &actorTTLCache{
	ttl:     actorCacheTTL,
	entries: make(map[uint32]cachedActor),
}

// ActorForUID resolves a kernel UID into a human-readable identity,
// caching results in memory for 5 minutes.
func ActorForUID(uid uint32) Actor {
	return defaultActorCache.getOrLookup(uid, time.Now(), user.LookupId)
}

func (c *actorTTLCache) getOrLookup(uid uint32, now time.Time, lookupID func(string) (*user.User, error)) Actor {
	if uid == 0 {
		return actorForUIDWith(0, nil)
	}

	c.mu.RLock()
	entry, ok := c.entries[uid]
	c.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.actor
	}

	actor := actorForUIDWith(uid, lookupID)

	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[uint32]cachedActor)
	}
	if len(c.entries) >= maxActorCacheEntries {
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxActorCacheEntries {
			clear(c.entries)
		}
	}
	c.entries[uid] = cachedActor{
		actor:     actor,
		expiresAt: now.Add(c.ttl),
	}
	c.mu.Unlock()

	return actor
}

func actorForUIDWith(uid uint32, lookupID func(string) (*user.User, error)) Actor {
	actor := Actor{
		UID:      uid,
		Username: strconv.FormatUint(uint64(uid), 10),
		UserKind: "system",
	}

	if uid == 0 {
		actor.Username = "root"
		actor.UserKind = "root"
		return actor
	}

	if lookupID == nil {
		return actor
	}

	if u, err := lookupID(actor.Username); err == nil {
		if u.Username != "" {
			actor.Username = u.Username
		}
		if uid >= 1000 {
			actor.UserKind = "login"
		}
	}

	return actor
}
