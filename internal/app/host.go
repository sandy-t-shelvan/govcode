package app

import (
	"crypto/fips140"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Host security checks for STIG-hardened RHEL: kernel FIPS mode, the Go
// Cryptographic Module running in FIPS mode, SELinux enforcing, and whether
// fapolicyd lets govcode open scripting-language files. The paths and
// probes are variables so tests can replace them.
var (
	fipsPath         = "/proc/sys/crypto/fips_enabled"
	selinuxPath      = "/sys/fs/selinux/enforce"
	goFIPS           = fips140.Enabled
	fapolicydRunning = func() bool {
		comms, _ := filepath.Glob("/proc/[0-9]*/comm")
		for _, c := range comms {
			if v, _ := readFlag(c); v == "fapolicyd" {
				return true
			}
		}
		return false
	}
	probeOpen = os.Open
)

func readFlag(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// checkHost reports FIPS and SELinux state. With host.require_* set, a
// missing property is a FAIL (and fatal); otherwise strict mode warns.
func (a *App) checkHost(add func(name, status, detail string)) {
	p := a.Policy
	miss := func(required bool) string {
		switch {
		case required:
			return "FAIL"
		case p.Strict():
			return "WARN"
		}
		return "SKIP"
	}
	kernel, ok := readFlag(fipsPath)
	switch {
	case ok && kernel == "1" && goFIPS():
		add("host FIPS", "PASS", "kernel FIPS mode on; Go Cryptographic Module in FIPS 140-3 mode")
	case ok && kernel == "1":
		add("host FIPS", miss(p.Host.RequireFIPS), "kernel FIPS mode on, but this govcode binary is not in FIPS mode (use a release build: GOFIPS140=v1.0.0)")
	case !goFIPS():
		add("host FIPS", miss(p.Host.RequireFIPS), "kernel FIPS mode off and this binary is not in FIPS mode")
	default:
		add("host FIPS", miss(p.Host.RequireFIPS), "binary in FIPS mode, but kernel FIPS mode is off (fips-mode-setup --enable)")
	}
	switch v, ok := readFlag(selinuxPath); {
	case ok && v == "1":
		add("SELinux", "PASS", "enforcing")
	case ok:
		add("SELinux", miss(p.Host.RequireSELinux), "permissive (setenforce 1, and SELINUX=enforcing in /etc/selinux/config)")
	default:
		add("SELinux", miss(p.Host.RequireSELinux), "not enabled on this host")
	}
	checkFapolicyd(p.StateDir, add)
}

// checkFapolicyd opens a Python-typed file in the state directory, where
// the agent's worktrees live. fapolicyd's default rules refuse non-root
// processes any access to untrusted scripting-language files, so without
// an allow rule govcode cannot read or edit them. Never fatal.
func checkFapolicyd(stateDir string, add func(name, status, detail string)) {
	if !fapolicydRunning() {
		add("fapolicyd", "SKIP", "not running")
		return
	}
	// CreateTemp opens with O_EXCL: in the group-writable state directory a
	// symlink planted by another user cannot redirect the write.
	f, err := os.CreateTemp(stateDir, ".fapolicyd-probe-*.py")
	if err != nil {
		add("fapolicyd", "SKIP", "cannot write a probe file: "+err.Error())
		return
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.WriteString("#!/usr/bin/python3\n"); err != nil {
		add("fapolicyd", "SKIP", "cannot write a probe file: "+err.Error())
		return
	}
	// Reopen through the descriptor, not the name, which another user could
	// swap for a symlink or a FIFO. It is still a new open that fapolicyd checks.
	r, err := probeOpen("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		add("fapolicyd", "WARN", "govcode cannot open scripting-language files in "+stateDir+" ("+err.Error()+"): "+
			"install -m 644 /usr/share/govcode/deploy/fapolicyd/65-govcode.rules /etc/fapolicyd/rules.d/, add the repository root (and the state directory, if not under /var/lib/govcode), and run fagenrules --load")
		return
	}
	r.Close()
	add("fapolicyd", "PASS", "govcode may open scripting-language files in "+stateDir)
}
