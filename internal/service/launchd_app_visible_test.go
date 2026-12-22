package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// visibleApp is a testApp with a visible path. Any bundle with a launcher
// counts as Localport's.
func visibleApp(t *testing.T) (a sessionApp, warnings *[]string) {
	t.Helper()
	unixInitOnly(t)
	warnings = &[]string{}
	a = testApp(t, nil)
	a.visible = filepath.Join(t.TempDir(), AppName)
	a.identify = func(_ context.Context, bundle string) error {
		_, err := os.Lstat(filepath.Join(bundle, appExecutable))
		return err
	}
	a.warn = func(text string) { *warnings = append(*warnings, text) }
	return a, warnings
}

func visibleVersion(t *testing.T, a sessionApp) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(a.visible, appExecutable))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Every install writes the visible copy, even a deleted one. Uninstall removes it.
func TestVisibleAppFollowsTheInstall(t *testing.T) {
	a, warnings := visibleApp(t)
	ctx := context.Background()
	for _, version := range []string{"v1", "v2"} {
		a.archive = testArchive(t, version)
		if err := a.install(ctx); err != nil {
			t.Fatal(err)
		}
		if got := visibleVersion(t, a); got != version {
			t.Fatalf("visible app = %q, want %s", got, version)
		}
	}
	if err := os.RemoveAll(a.visible); err != nil {
		t.Fatal(err)
	}
	if err := a.install(ctx); err != nil {
		t.Fatal(err)
	}
	if got := visibleVersion(t, a); got != "v2" {
		t.Fatalf("visible app after a delete = %q, want v2", got)
	}
	assertNoLeftovers(t, a)
	if err := a.uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{a.visible, a.path} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left by uninstall: %v", p, err)
		}
	}
	if len(*warnings) != 0 {
		t.Errorf("warnings %q, want none", *warnings)
	}
}

// Install and uninstall succeed beside an entry that is not Localport's, keep it
// and warn once each.
func TestVisibleAppKeepsAForeignEntry(t *testing.T) {
	for name, create := range map[string]func(t *testing.T, path string) (kept string){
		"directory": func(t *testing.T, path string) string {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(path, "other"), "theirs")
			return filepath.Join(path, "other")
		},
		"file": func(t *testing.T, path string) string {
			writeFile(t, path, "theirs")
			return path
		},
		"symlink to a Localport app": func(t *testing.T, path string) string {
			target := t.TempDir()
			if err := os.MkdirAll(filepath.Join(target, filepath.Dir(appExecutable)), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(target, appExecutable), "theirs")
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(path, appExecutable)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, warnings := visibleApp(t)
			kept := create(t, a.visible)
			before, err := os.Lstat(a.visible)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.install(context.Background()); err != nil {
				t.Fatalf("install = %v, want success", err)
			}
			if got := installedVersion(t, a); got != "v1" {
				t.Fatalf("launcher = %q, want v1", got)
			}
			if len(*warnings) != 1 || !strings.Contains((*warnings)[0], a.visible) {
				t.Fatalf("warnings %q, want one naming %s", *warnings, a.visible)
			}
			if err := a.uninstall(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(*warnings) != 2 || !strings.Contains((*warnings)[1], a.visible) {
				t.Fatalf("warnings %q, want one more from uninstall", *warnings)
			}
			after, err := os.Lstat(a.visible)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("foreign entry replaced: %v", err)
			}
			if b, err := os.ReadFile(kept); err != nil || string(b) != "theirs" {
				t.Fatalf("foreign content = %q, %v", b, err)
			}
		})
	}
}

// An entry swapped in after the first check is caught by the second, made in a
// root-only directory, and put back.
func TestVisibleAppSwappedAfterTheFirstLook(t *testing.T) {
	for name, act := range map[string]func(a sessionApp) error{
		"install":   func(a sessionApp) error { return a.install(context.Background()) },
		"uninstall": func(a sessionApp) error { return a.uninstall(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := visibleApp(t)
			if err := a.install(context.Background()); err != nil {
				t.Fatal(err)
			}
			identify := a.identify
			a.identify = func(ctx context.Context, bundle string) error {
				err := identify(ctx, bundle)
				if bundle == a.visible {
					if err := os.RemoveAll(a.visible); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(a.visible, 0o755); err != nil {
						t.Fatal(err)
					}
					writeFile(t, filepath.Join(a.visible, "other"), "theirs")
				}
				return err
			}
			if err := act(a); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(filepath.Join(a.visible, "other")); err != nil || string(b) != "theirs" {
				t.Fatalf("swapped entry = %q, %v; want it put back", b, err)
			}
		})
	}
}

func TestVisibleAppFailureIsAWarning(t *testing.T) {
	a, warnings := visibleApp(t)
	a.visible = filepath.Join(t.TempDir(), "missing", AppName)
	if err := a.install(context.Background()); err != nil {
		t.Fatalf("install = %v, want success", err)
	}
	if got := installedVersion(t, a); got != "v1" {
		t.Fatalf("launcher = %q, want v1", got)
	}
	if len(*warnings) != 1 {
		t.Fatalf("warnings %q, want one", *warnings)
	}
	assertNoLeftovers(t, a)
}

// When another entry has taken the place of a foreign one, the foreign one is
// held and named in a warning. The next run puts it back if the place is free.
func TestVisibleAppKeepsAForeignEntryThatCannotGoBack(t *testing.T) {
	for name, act := range map[string]func(a sessionApp) error{
		"install":   func(a sessionApp) error { return a.install(context.Background()) },
		"uninstall": func(a sessionApp) error { return a.uninstall(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			a, warnings := visibleApp(t)
			if err := a.install(context.Background()); err != nil {
				t.Fatal(err)
			}
			identify := a.identify
			a.identify = func(ctx context.Context, bundle string) error {
				err := identify(ctx, bundle)
				if err := os.RemoveAll(a.visible); err != nil {
					t.Fatal(err)
				}
				content := "second"
				if bundle == a.visible {
					content = "first"
				}
				if err := os.Mkdir(a.visible, 0o755); err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(a.visible, "other"), content)
				return err
			}
			if err := act(a); err != nil {
				t.Fatal(err)
			}
			held, _ := filepath.Glob(filepath.Join(filepath.Dir(a.path), heldPrefix+"*", AppName))
			if len(held) != 1 || len(*warnings) != 1 || !strings.Contains((*warnings)[0], held[0]) {
				t.Fatalf("held %q, warnings %q; want one entry, named", held, *warnings)
			}
			if b, err := os.ReadFile(filepath.Join(held[0], "other")); err != nil || string(b) != "first" {
				t.Fatalf("held entry = %q, %v", b, err)
			}
			if b, err := os.ReadFile(filepath.Join(a.visible, "other")); err != nil || string(b) != "second" {
				t.Fatalf("visible entry = %q, %v", b, err)
			}

			a.identify = identify
			if err := os.RemoveAll(a.visible); err != nil {
				t.Fatal(err)
			}
			if err := a.install(context.Background()); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(filepath.Join(a.visible, "other")); err != nil || string(b) != "first" {
				t.Fatalf("visible entry after the next run = %q, %v; want the held one back", b, err)
			}
			if held, _ := filepath.Glob(filepath.Join(filepath.Dir(a.path), heldPrefix+"*")); len(held) != 0 {
				t.Fatalf("held directories left: %q", held)
			}
		})
	}
}

// Uninstall removes the visible app and puts a held foreign entry in its place.
func TestVisibleAppHeldEntryReturnsOnceTheAppIsRemoved(t *testing.T) {
	a, _ := visibleApp(t)
	if err := a.install(context.Background()); err != nil {
		t.Fatal(err)
	}
	held := filepath.Join(filepath.Dir(a.path), heldPrefix+"1", AppName)
	if err := os.MkdirAll(held, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(held, "other"), "theirs")
	if err := a.uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(a.visible, "other")); err != nil || string(b) != "theirs" {
		t.Fatalf("visible entry = %q, %v; want the held one back", b, err)
	}
}
