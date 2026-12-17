package hostmode

import (
	"errors"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/localport/agent/internal/errcode"
)

// The image's account files hold exactly ImageIDs.
func TestImageIDsMatchTheImageFiles(t *testing.T) {
	ids := func(file string, fields ...int) []uint32 {
		b, err := os.ReadFile("../../packaging/host/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var out []uint32
		for line := range strings.Lines(string(b)) {
			f := strings.Split(strings.TrimSpace(line), ":")
			for _, i := range fields {
				id, err := strconv.ParseUint(f[i], 10, 32)
				if err != nil {
					t.Fatalf("%s: %q", file, line)
				}
				if id != 0 && !slices.Contains(out, uint32(id)) {
					out = append(out, uint32(id))
				}
			}
		}
		slices.Sort(out)
		return out
	}
	if got := ids("passwd", 2); !slices.Equal(got, ImageIDs.UIDs) {
		t.Fatalf("passwd uids %v, want %v", got, ImageIDs.UIDs)
	}
	if got := ids("group", 2); !slices.Equal(got, ImageIDs.GIDs) {
		t.Fatalf("group gids %v, want %v", got, ImageIDs.GIDs)
	}
	if got := ids("passwd", 3); !slices.Equal(got, ImageIDs.UIDs) {
		t.Fatalf("passwd primary gids %v, want the account's own %v", got, ImageIDs.UIDs)
	}
}

// A host account or group holding an image id refuses the session (AG176);
// a clean host passes; a lookup that fails otherwise is AG178.
func TestCheckSessionIDs(t *testing.T) {
	r := Reserved{UIDs: []uint32{60706}, GIDs: []uint32{60708}}
	noUser := func(id string) (*user.User, error) {
		n, _ := strconv.Atoi(id)
		return nil, user.UnknownUserIdError(n)
	}
	noGroup := func(id string) (*user.Group, error) { return nil, user.UnknownGroupIdError(id) }
	for _, tc := range []struct {
		name string
		uid  func(string) (*user.User, error)
		gid  func(string) (*user.Group, error)
		want errcode.Code
	}{
		{"clean host", noUser, noGroup, ""},
		{"host account", func(string) (*user.User, error) { return &user.User{Username: "svc"}, nil }, noGroup, errcode.HostModeIDCollision},
		{"host group", noUser, func(string) (*user.Group, error) { return &user.Group{Name: "svc"}, nil }, errcode.HostModeIDCollision},
		{"lookup failure", func(string) (*user.User, error) { return nil, errors.New("nss: unavailable") }, noGroup, errcode.HostModeUnreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSessionIDs(r, tc.uid, tc.gid)
			c, coded := errors.AsType[*errcode.Error](err)
			if tc.want == "" && err != nil || tc.want != "" && (!coded || c.Code != tc.want) {
				t.Fatalf("checkSessionIDs = %v, want %q", err, tc.want)
			}
		})
	}
}
