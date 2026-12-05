package pamservice

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// host builds a host root with /etc/pam.d, the os-release lines and the
// service files included by name, and returns it with a record path.
func host(t *testing.T, osRelease string, services ...string) (root, record string) {
	t.Helper()
	root = t.TempDir()
	mkdir(t, filepath.Join(root, "etc/pam.d"))
	writeFile(t, filepath.Join(root, "etc/os-release"), osRelease)
	for _, s := range services {
		writeFile(t, filepath.Join(root, "etc/pam.d", s), "# "+s+"\n")
	}
	return root, filepath.Join(t.TempDir(), RecordName)
}

func mkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	mkdir(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists (%v), want it absent", path, err)
	}
}

var (
	debianIncludes = []string{"common-auth", "common-account", "common-password", "common-session"}
	redhatIncludes = []string{"password-auth", "postlogin"}
	suseIncludes   = []string{"common-auth", "common-account", "common-password", "common-session"}
)

// The template follows the os-release ID, then ID_LIKE, and is taken only
// when every file it includes exists; anything else gets the direct stack.
func TestChooseTemplate(t *testing.T) {
	for _, c := range []struct {
		name, osRelease string
		services        []string
		want            string
	}{
		{"debian", "ID=debian\n", debianIncludes, "debian"},
		{"ubuntu through ID_LIKE", "ID=ubuntu\nID_LIKE=debian\n", debianIncludes, "debian"},
		{"rocky through a quoted ID_LIKE chain", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", redhatIncludes, "redhat"},
		{"fedora", "ID=fedora\n", redhatIncludes, "redhat"},
		{"opensuse-leap", "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n", suseIncludes, "suse"},
		{"arch", "ID=arch\n", []string{"system-remote-login"}, "arch"},
		{"alpine", "ID=alpine\n", nil, "alpine"},
		{"unknown ID (Yocto)", "ID=poky\n", debianIncludes, directStack},
		{"no os-release", "", nil, directStack},
		{"debian missing an include", "ID=debian\n", debianIncludes[1:], directStack},
		{"redhat missing postlogin", "ID=rhel\n", redhatIncludes[:1], directStack},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, _ := host(t, c.osRelease, c.services...)
			if got, want := Choose(root), template(c.want); !bytes.Equal(got, want) {
				t.Fatalf("Choose = %.60q..., want the %s template", got, c.want)
			}
		})
	}
}

// Every template's include lines are seen by the include check, so a family
// template is never taken on a host missing one of its includes.
func TestEveryIncludeIsChecked(t *testing.T) {
	include := regexp.MustCompile(`(?m)^(@include\s+\S+|-?\w+\s+(include|substack)\s+\S+)`)
	for family, services := range map[string][]string{
		"debian": debianIncludes, "redhat": redhatIncludes, "suse": suseIncludes, "arch": {"system-remote-login"},
	} {
		n := len(include.FindAll(template(family), -1))
		if n == 0 {
			t.Fatalf("%s template has no include line", family)
		}
		root, _ := host(t, "")
		for _, s := range services {
			writeFile(t, filepath.Join(root, "etc/pam.d", s), "")
		}
		if !includesPresent(root, template(family)) {
			t.Fatalf("%s: includes not found with %v present", family, services)
		}
		for _, s := range services {
			if err := os.Remove(filepath.Join(root, "etc/pam.d", s)); err != nil {
				t.Fatal(err)
			}
			if includesPresent(root, template(family)) {
				t.Fatalf("%s: includes accepted without %s", family, s)
			}
			writeFile(t, filepath.Join(root, "etc/pam.d", s), "")
		}
	}
	if !includesPresent(t.TempDir(), template(directStack)) {
		t.Fatal("the direct stack must include nothing")
	}
}

// The direct stack requires only pam_unix and pam_nologin; every other
// module is an optional line a host without the module skips.
func TestDirectStackRequiresOnlyUnixAndNologin(t *testing.T) {
	for line := range strings.SplitSeq(string(template(directStack)), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") || f[1] != "required" {
			if len(f) >= 3 && f[1] == "optional" && !strings.HasPrefix(f[0], "-") {
				t.Errorf("optional line %q lacks the - prefix", line)
			}
			continue
		}
		if f[2] != "pam_unix.so" && f[2] != "pam_nologin.so" && f[2] != "pam_deny.so" {
			t.Errorf("required line %q names a module a minimal image may lack", line)
		}
	}
}

func TestReadyWritesAndRecordsAnAbsentFile(t *testing.T) {
	root, record := host(t, "ID=poky\n")
	if got, err := Ready(root, record); err != nil || got != Written {
		t.Fatalf("Ready = %v, %v; want Written", got, err)
	}
	path := filepath.Join(root, ServiceFile)
	if got := readFile(t, path); got != string(template(directStack)) {
		t.Fatalf("%s = %q, want the direct stack", path, got)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode() != 0o644 {
		t.Fatalf("%s mode %v, %v; want 0644", path, fi, err)
	}
	if fi, err := os.Lstat(record); err != nil || fi.Mode() != 0o600 || readFile(t, record) != digest(template(directStack))+"\n" {
		t.Fatalf("record %v, %v; want 0600 holding the template's digest", fi, err)
	}
	// A second run finds it current and writes nothing.
	ino := inode(t, path)
	if got, err := Ready(root, record); err != nil || got != Current || inode(t, path) != ino {
		t.Fatalf("second Ready = %v, %v (rewritten %v); want Current, untouched", got, err, inode(t, path) != ino)
	}
}

// /etc/pam.d is created when only /usr/lib/pam.d exists.
func TestReadyCreatesEtcPamD(t *testing.T) {
	root := t.TempDir()
	mkdir(t, filepath.Join(root, "usr/lib/pam.d"))
	mkdir(t, filepath.Join(root, "etc"))
	record := filepath.Join(t.TempDir(), RecordName)
	if got, err := Ready(root, record); err != nil || got != Written {
		t.Fatalf("Ready = %v, %v; want Written", got, err)
	}
	if fi, err := os.Stat(filepath.Join(root, "etc/pam.d")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("/etc/pam.d %v, %v; want 0755", fi, err)
	}
}

// A file unchanged since localport wrote it is rewritten when the template
// changed; an edited one is kept and the template goes to .new.
func TestReadyUpdatesOnlyAnUneditedFile(t *testing.T) {
	root, record := host(t, "ID=poky\n")
	path := filepath.Join(root, ServiceFile)
	old := "#%PAM-1.0\n# an older template\n"
	writeFile(t, path, old)
	writeFile(t, record, digest([]byte(old))+"\n")
	if err := os.Chmod(record, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Ready(root, record); err != nil || got != Updated {
		t.Fatalf("Ready over an unedited file = %v, %v; want Updated", got, err)
	}
	if readFile(t, path) != string(template(directStack)) || readFile(t, record) != digest(template(directStack))+"\n" {
		t.Fatal("the unedited file or its record was not brought to the template")
	}

	edited := readFile(t, path) + "session optional pam_motd.so\n"
	writeFile(t, path, edited)
	if got, err := Ready(root, record); err != nil || got != Edited {
		t.Fatalf("Ready over an edited file = %v, %v; want Edited", got, err)
	}
	if readFile(t, path) != edited {
		t.Fatal("the edited file was rewritten")
	}
	if readFile(t, path+".new") != string(template(directStack)) {
		t.Fatal(".new does not hold the template")
	}
	// An equal .new is not rewritten.
	ino := inode(t, path+".new")
	if got, err := Ready(root, record); err != nil || got != Edited || inode(t, path+".new") != ino {
		t.Fatalf("second Ready = %v, %v; want Edited with .new untouched", got, err)
	}
	// The administrator takes the .new: record adopted, .new removed.
	writeFile(t, path, readFile(t, path+".new"))
	if got, err := Ready(root, record); err != nil || got != Current {
		t.Fatalf("Ready after adopting .new = %v, %v; want Current", got, err)
	}
	absent(t, path+".new")
}

// A file equal to the template with a stale record (a crash between the
// rename and the record write) has its record brought in step.
func TestReadyAdoptsAStaleRecord(t *testing.T) {
	root, record := host(t, "ID=poky\n")
	writeFile(t, filepath.Join(root, ServiceFile), string(template(directStack)))
	writeFile(t, record, digest([]byte("something else"))+"\n")
	if err := os.Chmod(record, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Ready(root, record); err != nil || got != Current {
		t.Fatalf("Ready = %v, %v; want Current", got, err)
	}
	if readFile(t, record) != digest(template(directStack))+"\n" {
		t.Fatal("the stale record was not replaced")
	}
}

// Files localport did not write are never touched: no record (a package's
// or an administrator's), or a service in /usr/lib/pam.d only.
func TestReadyLeavesFilesItDoesNotManage(t *testing.T) {
	root, record := host(t, "ID=poky\n")
	path := filepath.Join(root, ServiceFile)
	writeFile(t, path, "package file\n")
	if got, err := Ready(root, record); err != nil || got != NotManaged || readFile(t, path) != "package file\n" {
		t.Fatalf("Ready without a record = %v, %v; want NotManaged and the file untouched", got, err)
	}
	absent(t, record)
	absent(t, path+".new")

	root, record = host(t, "ID=poky\n")
	writeFile(t, filepath.Join(root, "usr/lib/pam.d/localport"), "vendor\n")
	if got, err := Ready(root, record); err != nil || got != NotManaged {
		t.Fatalf("Ready with a vendor file = %v, %v; want NotManaged", got, err)
	}
	absent(t, filepath.Join(root, ServiceFile))
	absent(t, record)
}

// Hosts with /etc/pam.conf only, and hosts without PAM, get nothing.
func TestReadyWritesNothingWithoutAServiceDirectory(t *testing.T) {
	for name, files := range map[string][]string{"pam.conf only": {"etc/pam.conf"}, "no PAM": nil} {
		root := t.TempDir()
		for _, f := range files {
			writeFile(t, filepath.Join(root, f), "other auth required pam_deny.so\n")
		}
		record := filepath.Join(t.TempDir(), RecordName)
		if got, err := Ready(root, record); err != nil || got != NoServiceDir {
			t.Fatalf("%s: Ready = %v, %v; want NoServiceDir", name, got, err)
		}
		absent(t, filepath.Join(root, "etc/pam.d"))
		absent(t, record)
	}
}

// A failed write records nothing, so the next run writes again.
func TestReadyFailedWriteRecordsNothing(t *testing.T) {
	root, record := host(t, "ID=poky\n")
	prev := writeService
	t.Cleanup(func() { writeService = prev })
	erofs := errors.New("read-only file system")
	writeService = func(string, []byte) error { return erofs }
	if _, err := Ready(root, record); !errors.Is(err, erofs) {
		t.Fatalf("Ready with a failing write = %v, want that failure", err)
	}
	absent(t, record)
	absent(t, filepath.Join(root, ServiceFile))
	// An unedited file whose rewrite fails keeps its old record.
	writeService = prev
	old := "#%PAM-1.0\n# an older template\n"
	writeFile(t, filepath.Join(root, ServiceFile), old)
	writeFile(t, record, digest([]byte(old))+"\n")
	if err := os.Chmod(record, 0o600); err != nil {
		t.Fatal(err)
	}
	writeService = func(string, []byte) error { return erofs }
	if _, err := Ready(root, record); !errors.Is(err, erofs) || readFile(t, record) != digest([]byte(old))+"\n" {
		t.Fatalf("failed rewrite = %v with record %q, want the failure and the old record", err, readFile(t, record))
	}
}

// A first write records before it writes: a crash between the two leaves a
// record and no file, which the next run writes and keeps managing; a
// record that cannot be written leaves no file behind.
func TestReadyFirstWriteRecoversFromACrash(t *testing.T) {
	root, record := host(t, "ID=poky\n")
	path := filepath.Join(root, ServiceFile)
	want := Choose(root)
	// The state a crash after the record write leaves.
	writeFile(t, record, digest(want)+"\n")
	if err := os.Chmod(record, 0o600); err != nil {
		t.Fatal(err)
	}
	if outcome, err := Ready(root, record); err != nil || outcome != Written || readFile(t, path) != string(want) {
		t.Fatalf("Ready after a crash = %v, %v; want the file written", outcome, err)
	}
	if outcome, err := Ready(root, record); err != nil || outcome != Current {
		t.Fatalf("next Ready = %v, %v; want the file managed and current", outcome, err)
	}

	root, _ = host(t, "ID=poky\n")
	blocked := filepath.Join(t.TempDir(), "record-is-a-directory")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Ready(root, blocked); err == nil {
		t.Fatal("Ready with an unwritable record succeeded")
	}
	absent(t, filepath.Join(root, ServiceFile))
}

// The embedded templates are the files the packages install: nfpm reads
// each from the embedded directory.
func TestPackagesInstallTheEmbeddedTemplates(t *testing.T) {
	yaml := readFile(t, "../../packaging/nfpm/localport.yaml")
	for _, family := range []string{"debian", "redhat", "alpine"} {
		src := "src: internal/pamservice/templates/localport." + family
		if !strings.Contains(yaml, src) {
			t.Errorf("nfpm config lacks %q", src)
		}
		if readFile(t, "templates/localport."+family) != string(template(family)) {
			t.Errorf("embedded %s template differs from its file", family)
		}
	}
	if strings.Contains(yaml, "packaging/pam/") {
		t.Error("nfpm config names the old template directory")
	}
}
