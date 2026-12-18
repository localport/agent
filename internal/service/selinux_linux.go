package service

import (
	"context"
	_ "embed"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
)

// selinuxModule is the localport policy module for the targeted policy
// (Fedora, RHEL 8 and later): the agent and launcher domains and the file
// contexts of every path below.
//
//go:embed selinux/localport.cil
var selinuxModule []byte

// selinuxModulePriority is above the distribution modules' 100.
const selinuxModulePriority = "200"

// selinuxStore is the targeted policy's module store; a host without it
// (no SELinux tools, or another policy) gets no module.
const selinuxStore = "/var/lib/selinux/targeted"

// selinuxLabelled are the paths the module's file contexts name.
var selinuxLabelled = []string{
	"/usr/bin/localport", "/usr/local/bin/localport", "/opt/bin/localport",
	"/etc/localport-device", "/var/lib/localport", "/run/localport", "/var/run/localport",
}

// selinuxTools are the commands policy changes run; tests replace them.
var selinuxTools = struct {
	run      func(ctx context.Context, name string, args ...string) (string, error)
	lookPath func(string) (string, error)
	store    string
	tempDir  string
}{policyRun, exec.LookPath, selinuxStore, "/run"}

// policyRun is managerRun without commandTimeout: a policy rebuild can take
// minutes on a slow host.
func policyRun(ctx context.Context, name string, args ...string) (string, error) {
	return asManagerError(runCommand(ctx, name, args...))
}

// InstallSELinuxPolicy installs or upgrades the policy module on a host with the
// targeted policy, also while SELinux is disabled. With SELinux enabled it then
// loads the policy and relabels the module's paths. Run it as root before the
// launcher service starts, whose unit names a domain of the module.
func InstallSELinuxPolicy(ctx context.Context) error {
	if !selinuxStorePresent() {
		return nil
	}
	dir, err := os.MkdirTemp(selinuxTools.tempDir, "localport-selinux-")
	if err != nil {
		return errDefinition.With(err, "stage the SELinux policy module")
	}
	defer os.RemoveAll(dir)
	// semodule names the module after the file.
	path := filepath.Join(dir, "localport.cil")
	if err := os.WriteFile(path, selinuxModule, 0o600); err != nil {
		return errDefinition.With(err, "stage the SELinux policy module")
	}
	if _, err := selinuxTools.run(ctx, "semodule", "-n", "-s", "targeted", "-X", selinuxModulePriority, "-i", path); err != nil {
		return err
	}
	return relabelIfEnabled(ctx)
}

// RemoveSELinuxPolicy undoes InstallSELinuxPolicy. Run it as root once the
// services are gone.
func RemoveSELinuxPolicy(ctx context.Context) error {
	if !selinuxStorePresent() {
		return nil
	}
	installed, err := selinuxModuleInstalled()
	if err != nil || !installed {
		return err
	}
	if _, err := selinuxTools.run(ctx, "semodule", "-n", "-s", "targeted", "-X", selinuxModulePriority, "-r", "localport"); err != nil {
		return err
	}
	return relabelIfEnabled(ctx)
}

func selinuxStorePresent() bool {
	if _, err := selinuxTools.lookPath("semodule"); err != nil {
		return false
	}
	fi, err := os.Stat(selinuxTools.store)
	return err == nil && fi.IsDir()
}

// selinuxModuleInstalled looks for the module at selinuxModulePriority only.
func selinuxModuleInstalled() (bool, error) {
	_, err := os.Stat(filepath.Join(selinuxTools.store, "active", "modules", selinuxModulePriority, "localport"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errDefinition.With(err, "read the SELinux module store")
	}
	return true, nil
}

// relabelIfEnabled loads the policy and restores the labels of
// selinuxLabelled when SELinux is enabled; restorecon -i skips missing paths.
func relabelIfEnabled(ctx context.Context) error {
	if _, err := selinuxTools.lookPath("selinuxenabled"); err != nil {
		return nil
	}
	if _, err := selinuxTools.run(ctx, "selinuxenabled"); err != nil {
		if _, ok := errors.AsType[*CommandError](err); ok {
			return nil
		}
		return err
	}
	if _, err := selinuxTools.run(ctx, "load_policy"); err != nil {
		return err
	}
	_, err := selinuxTools.run(ctx, "restorecon", append([]string{"-i", "-R"}, selinuxLabelled...)...)
	return err
}
