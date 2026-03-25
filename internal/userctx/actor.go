package userctx

import (
	"fmt"
	"os/user"
	"strconv"
)

// Actor describes the user identity attached to a process.
type Actor struct {
	UID      uint32
	Username string
	UserKind string
}

// ActorForUID resolves a kernel UID into a human-readable identity.
func ActorForUID(uid uint32) Actor {
	return actorForUIDWith(uid, user.LookupId)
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

	if u, err := lookupID(fmt.Sprintf("%d", uid)); err == nil {
		if u.Username != "" {
			actor.Username = u.Username
		}
		if uid >= 1000 {
			actor.UserKind = "login"
		}
	}

	return actor
}
