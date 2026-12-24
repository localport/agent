package selfinstall

import (
	"errors"
	"slices"
	"testing"
)

// Each version is newer than the one before it; -dirty does not count.
func TestCompareVersions(t *testing.T) {
	ordered := []string{"dev", "v0.9.0", "v0.10.0-rc.2", "v0.10.0-rc.2-3-gabc1234", "v0.10.0-rc.2-12-gabc1234", "v0.10.0-rc.10", "v0.10.0", "v0.10.0-1-gabc1234", "v0.10.1-rc.1", "v0.10.1", "v1.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			if got, want := CompareVersions(a, b), slices.Compare([]int{i}, []int{j}); got != want {
				t.Errorf("CompareVersions(%s, %s) = %d, want %d", a, b, got, want)
			}
		}
	}
	for _, same := range [][2]string{{"v0.10.0", "0.10.0"}, {"v0.10.0", "v0.10.0-dirty"}, {"dev", "ab12cd3"}, {"", "v1.2"}, {"dev", "v99999999999999999999.0.0"}} {
		if got := CompareVersions(same[0], same[1]); got != 0 {
			t.Errorf("CompareVersions(%s, %s) = %d, want 0", same[0], same[1], got)
		}
	}
}

func TestShouldReplace(t *testing.T) {
	for _, c := range []struct {
		name               string
		running, installed Build
		want               bool
		err                error
	}{
		{"same content", Build{"v1.0.0", "a"}, Build{"v1.0.0", "a"}, false, nil},
		{"same content, version unreadable", Build{"v1.0.0", "a"}, Build{"", "a"}, false, nil},
		{"own file replaced by an upgrade", Build{"v1.0.0", "a"}, Build{"v2.0.0", "a"}, false, errInstalledNewer},
		{"newer", Build{"v1.1.0", "a"}, Build{"v1.0.0", "b"}, true, nil},
		{"older", Build{"v1.0.0", "a"}, Build{"v1.1.0", "b"}, false, errInstalledNewer},
		{"older than a build after the tag", Build{"v1.0.0", "a"}, Build{"v1.0.0-2-gabc1234", "b"}, false, errInstalledNewer},
		{"unversioned over a release", Build{"dev", "a"}, Build{"v1.0.0", "b"}, false, errInstalledNewer},
		{"same release, other content", Build{"v1.0.0", "a"}, Build{"1.0.0", "b"}, false, errSameRelease},
		{"same candidate, other content", Build{"v1.0.0-rc.1", "a"}, Build{"v1.0.0-rc.1", "b"}, false, errSameRelease},
		{"rebuilt dirty tree", Build{"v1.0.0-dirty", "a"}, Build{"v1.0.0-dirty", "b"}, true, nil},
		{"rebuilt dev", Build{"dev", "a"}, Build{"dev", "b"}, true, nil},
	} {
		got, err := ShouldReplace(c.running, c.installed)
		if got != c.want || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: ShouldReplace = %v, %v; want %v, %v", c.name, got, err, c.want, c.err)
		}
	}
}
