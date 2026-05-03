// Package scanner contains individual persistence-checking modules and the
// Dirs configuration struct that lets callers (and tests) redirect each
// scanner to alternative filesystem paths.
package scanner

import "github.com/NullAILab/nullai-persistence-scanner/pkg/finding"

// Dirs holds the filesystem roots each scanner reads from.
// Override individual fields in tests to point at temp directories.
type Dirs struct {
	// Systemd unit directories (e.g. /etc/systemd/system)
	Systemd []string

	// Cron locations: may be individual files (/etc/crontab) or dirs (/etc/cron.d)
	Cron []string

	// CronUser is the directory that contains per-user crontab files
	CronUser string

	// Profiles lists individual shell init files to inspect
	Profiles []string

	// ProfileDirs lists directories whose contents are all inspected as profile scripts
	ProfileDirs []string

	// RcLocal is the path to /etc/rc.local (empty = skip)
	RcLocal string

	// InitD is the path to /etc/init.d (empty = skip)
	InitD string

	// LdPreload is the path to /etc/ld.so.preload (empty = skip)
	LdPreload string
}

// DefaultDirs returns the production filesystem paths for a typical Linux system.
func DefaultDirs() Dirs {
	return Dirs{
		Systemd:     []string{"/etc/systemd/system", "/usr/lib/systemd/system"},
		Cron:        []string{"/etc/crontab", "/etc/cron.d"},
		CronUser:    "/var/spool/cron/crontabs",
		ProfileDirs: []string{"/etc/profile.d"},
		Profiles:    []string{"/etc/profile", "/etc/bash.bashrc"},
		RcLocal:     "/etc/rc.local",
		InitD:       "/etc/init.d",
		LdPreload:   "/etc/ld.so.preload",
	}
}

// Scanner is a single persistence-checking module.
type Scanner interface {
	Name() string
	Scan(dirs Dirs) []finding.Finding
}

// RunAll runs every scanner in the slice and returns the combined findings.
func RunAll(scanners []Scanner, dirs Dirs) []finding.Finding {
	var all []finding.Finding
	for _, s := range scanners {
		all = append(all, s.Scan(dirs)...)
	}
	return all
}

// ─── shared heuristic patterns ─────────────────────────────────────────────

// suspiciousPaths are non-standard writable locations commonly used by malware.
var suspiciousPaths = []string{
	"/tmp/",
	"/dev/shm/",
	"/var/tmp/",
	"/run/shm/",
}

// suspiciousCmds are execution patterns that indicate remote code execution
// or reverse-shell activity.
var suspiciousCmds = []string{
	"curl ",
	"wget ",
	"bash -i",
	"sh -i",
	"nc ",
	"ncat ",
	"python -c",
	"python3 -c",
	"perl -e",
	"/dev/tcp/",
}

// containsSuspiciousPath reports whether line contains any suspicious path prefix.
func containsSuspiciousPath(line string) (string, bool) {
	for _, p := range suspiciousPaths {
		if containsFold(line, p) {
			return p, true
		}
	}
	return "", false
}

// containsSuspiciousCmd reports whether line contains any suspicious command pattern.
func containsSuspiciousCmd(line string) (string, bool) {
	for _, c := range suspiciousCmds {
		if containsFold(line, c) {
			return c, true
		}
	}
	return "", false
}

// containsFold is a case-insensitive strings.Contains.
func containsFold(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	sLow := toLower(s)
	subLow := toLower(sub)
	return contains(sLow, subLow)
}

func contains(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	b := make([]byte, len(s))
	for i := range s {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = c
	}
	return string(b)
}
