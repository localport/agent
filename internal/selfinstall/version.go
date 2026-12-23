// Package selfinstall installs, upgrades and removes the root-owned localport
// that the device services run on Linux and macOS when no system package
// provides one. Windows (internal/cli) uses its version and content rules.
package selfinstall

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/localport/agent/internal/errcode"
)

var (
	errInstalledNewer = errcode.New(errcode.InstalledNewer)
	errSameRelease    = errcode.New(errcode.SameReleaseDiffers)
)

// Build identifies a binary by the version it reports and its hex SHA-256.
type Build struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// versionPattern matches a release tag, with or without the v, and the suffixes
// of `git describe --tags --dirty`.
var versionPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?(?:-(\d+)-g[0-9a-f]+)?(-dirty)?$`)

// versionKey returns major, minor, patch, release candidate and commits since
// the tag. A final release sorts after its candidates. Other versions give nil,
// which sorts first.
func versionKey(v string) []int {
	m := versionPattern.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	key := make([]int, 0, 5)
	for i, missing := range []int{0, 0, 0, math.MaxInt, 0} {
		n := missing
		if s := m[i+1]; s != "" {
			var err error
			if n, err = strconv.Atoi(s); err != nil {
				return nil
			}
		}
		key = append(key, n)
	}
	return key
}

// CompareVersions is negative when a is older than b. A build after a tag sorts
// between the tag and the next, -dirty is ignored, and a version without a tag
// is older than any with one.
func CompareVersions(a, b string) int { return slices.Compare(versionKey(a), versionKey(b)) }

// isRelease reports whether v is exactly a release tag.
func isRelease(v string) bool {
	m := versionPattern.FindStringSubmatch(v)
	return m != nil && m[5] == "" && m[6] == ""
}

// ShouldReplace reports whether running replaces the installed copy; the same
// content does not. It refuses an older version, also with the same content: an
// upgrade then replaced the file this process runs from. It refuses another
// build of the same release.
func ShouldReplace(running, installed Build) (bool, error) {
	same := running.SHA256 == installed.SHA256
	switch order := CompareVersions(running.Version, installed.Version); {
	case order < 0:
		return false, errInstalledNewer.With(nil, fmt.Sprintf("installed %s, this binary %s", installed.Version, running.Version))
	case same:
		return false, nil
	case order == 0 && isRelease(running.Version) && isRelease(installed.Version):
		return false, errSameRelease.With(nil, installed.Version)
	}
	return true, nil
}

const versionTimeout = 10 * time.Second

// ReportedVersion returns the version `exe version` prints, or "". The caller
// has checked that only root or Administrators can change exe.
func ReportedVersion(ctx context.Context, exe string) string {
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, "version")
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil {
		return ""
	}
	// localport <version> (<commit>) built <date>
	if f := strings.Fields(out.String()); len(f) > 1 && f[0] == "localport" {
		return f[1]
	}
	return ""
}
