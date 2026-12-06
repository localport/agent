package hostmode

import (
	"errors"
	"fmt"
	"os/user"
	"strconv"

	"github.com/localport/agent/internal/errcode"
)

// Reserved holds the image's account ids: the agent account, the session
// account and the status group. With the host's PID namespace shared, a
// process running as one of them could signal or trace a host process with
// the same id, so no host account, group or process may use one.
type Reserved struct {
	UIDs []uint32
	GIDs []uint32
}

// ImageIDs are the fixed ids of packaging/host/{passwd,group}: localport
// 60706, localport-session 60707, group localport-status 60708. They sit in
// the range systemd leaves unused (60706-61183, systemd.io/UIDS-GIDS), below
// DynamicUser and container subuid ranges. Unused is no guarantee, so
// CheckSessionIDs runs before each session.
var ImageIDs = Reserved{UIDs: []uint32{60706, 60707}, GIDs: []uint32{60706, 60707, 60708}}

// CheckSessionIDs refuses (AG176) when the host's user or group database knows
// one of ImageIDs: through the C library and NSS (nss-systemd, sssd, LDAP) in a
// cgo build, /etc/passwd and /etc/group in the static build. Any other lookup
// failure is AG178.
func CheckSessionIDs() error {
	return checkSessionIDs(ImageIDs, user.LookupId, user.LookupGroupId)
}

func checkSessionIDs(r Reserved, lookupUID func(string) (*user.User, error), lookupGID func(string) (*user.Group, error)) error {
	for _, id := range r.UIDs {
		u, err := lookupUID(strconv.FormatUint(uint64(id), 10))
		if err == nil {
			return errcode.New(errcode.HostModeIDCollision).With(nil, fmt.Sprintf("host account %q uses uid %d", u.Username, id))
		}
		if !errors.As(err, new(user.UnknownUserIdError)) {
			return errcode.New(errcode.HostModeUnreadable).With(err, fmt.Sprintf("look up host uid %d", id))
		}
	}
	for _, id := range r.GIDs {
		g, err := lookupGID(strconv.FormatUint(uint64(id), 10))
		if err == nil {
			return errcode.New(errcode.HostModeIDCollision).With(nil, fmt.Sprintf("host group %q uses gid %d", g.Name, id))
		}
		if !errors.As(err, new(user.UnknownGroupIdError)) {
			return errcode.New(errcode.HostModeUnreadable).With(err, fmt.Sprintf("look up host gid %d", id))
		}
	}
	return nil
}
