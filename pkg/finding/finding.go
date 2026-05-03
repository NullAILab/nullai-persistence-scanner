// Package finding defines the Finding type shared across all scanners.
package finding

import "fmt"

// Severity indicates how suspicious a persistence entry is.
type Severity int

const (
	SeverityOK   Severity = iota // expected / benign
	SeverityInfo                  // informational — worth noting but not alarming
	SeverityWarn                  // suspicious — investigation recommended
)

// String returns a fixed-width status label.
func (s Severity) String() string {
	switch s {
	case SeverityOK:
		return " OK "
	case SeverityInfo:
		return "INFO"
	case SeverityWarn:
		return "WARN"
	}
	return "????"
}

// Finding is a single persistence entry discovered during a scan.
type Finding struct {
	Severity    Severity
	Scanner     string // "systemd" | "cron" | "profiles" | "legacy"
	Location    string // absolute file path
	Description string // short human-readable label
	Detail      string // extra context: suspicious line, age, remediation
}

// String formats the finding for terminal output.
func (f Finding) String() string {
	if f.Detail != "" {
		return fmt.Sprintf("[%s] %s — %s\n       %s", f.Severity, f.Location, f.Description, f.Detail)
	}
	return fmt.Sprintf("[%s] %s — %s", f.Severity, f.Location, f.Description)
}

// IsWarn returns true when the finding requires review.
func (f Finding) IsWarn() bool { return f.Severity == SeverityWarn }

// IsInfo returns true when the finding is informational.
func (f Finding) IsInfo() bool { return f.Severity == SeverityInfo }
