package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// localport.dev serves tunnel hostnames, region zones and edge DNS only.
// Services and docs live on localport.io. A URL with a path on localport.dev
// is a misplaced services link. The bare apex has no address record. A tunnel
// or device host with a scheme and no path is allowed.
var (
	tunnelDomainWithPath = regexp.MustCompile(`https?://[a-z0-9.-]*localport\.dev/\S`)
	tunnelDomainApex     = regexp.MustCompile(`https?://localport\.dev\b`)
)

func TestNoServicesURLOnTheTunnelDomain(t *testing.T) {
	root := ".."
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, hit := range tunnelDomainWithPath.FindAll(src, -1) {
			t.Errorf("%s: %q puts a path on the tunnel domain; services and docs live on localport.io", path, hit)
		}
		for _, hit := range tunnelDomainApex.FindAll(src, -1) {
			t.Errorf("%s: %q is the tunnel domain apex, which has no address record", path, hit)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// productionAPIHost in a test, as a literal or as the identity.DefaultAPIURL
// constant, could dial the production control plane; tests use a refusing
// address such as https://127.0.0.1:0. textOnlyUses lists the test files
// that name it only as text and never dial it.
var (
	productionAPIHost = regexp.MustCompile(`https?://api\.localport\.io\b|\bDefaultAPIURL\b`)
	textOnlyUses      = map[string]bool{
		"internal/errcode/render_test.go": true, // url.Error text in rendered messages
		"internal/config/domain_test.go":  true, // this check's own pattern
	}
)

func TestNoTestNamesTheProductionAPI(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && strings.HasPrefix(d.Name(), ".") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if textOnlyUses[filepath.ToSlash(rel)] {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if hit := productionAPIHost.Find(src); hit != nil {
			t.Errorf("%s: %q names the production API; use a refusing address such as https://127.0.0.1:0", rel, hit)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
