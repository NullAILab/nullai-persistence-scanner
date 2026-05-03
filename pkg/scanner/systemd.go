package scanner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NullAILab/nullai-persistence-scanner/pkg/finding"
)

// SystemdScanner inspects systemd unit files (.service, .timer, .path, .socket)
// for indicators of malicious persistence.
//
// MITRE ATT&CK: T1543.002 — Create or Modify System Process: Systemd Service
type SystemdScanner struct{}

// Name implements Scanner.
func (SystemdScanner) Name() string { return "systemd" }

// recentThreshold is the age below which a unit file is flagged as recently modified.
// Exported as a variable so tests can override it if needed.
var recentThreshold = 7 * 24 * time.Hour

// unitExtensions are the systemd unit types we inspect.
var unitExtensions = map[string]bool{
	".service": true,
	".timer":   true,
	".path":    true,
	".socket":  true,
}

// Scan implements Scanner.
func (SystemdScanner) Scan(dirs Dirs) []finding.Finding {
	var findings []finding.Finding
	for _, dir := range dirs.Systemd {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if !unitExtensions[filepath.Ext(e.Name())] {
				continue
			}
			path := filepath.Join(dir, e.Name())
			findings = append(findings, scanUnitFile(path)...)
		}
	}
	return findings
}

// scanUnitFile reads a single unit file and returns all findings for it.
func scanUnitFile(path string) []finding.Finding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	info, err := os.Stat(path)
	if err != nil {
		return nil
	}

	var findings []finding.Finding

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		key := strings.ToLower(line)

		// ExecStart / ExecStartPre / ExecStop — check the executable path and args
		if strings.HasPrefix(key, "execstart") || strings.HasPrefix(key, "execstartpre") || strings.HasPrefix(key, "execstop") {
			if p, ok := containsSuspiciousPath(line); ok {
				findings = append(findings, finding.Finding{
					Severity:    finding.SeverityWarn,
					Scanner:     "systemd",
					Location:    path,
					Description: fmt.Sprintf("Executable in suspicious path (%s)", p),
					Detail:      line,
				})
			}
			if _, ok := containsSuspiciousCmd(line); ok {
				findings = append(findings, finding.Finding{
					Severity:    finding.SeverityWarn,
					Scanner:     "systemd",
					Location:    path,
					Description: "Suspicious command pattern in unit",
					Detail:      line,
				})
			}
			if strings.Contains(line, "base64") {
				findings = append(findings, finding.Finding{
					Severity:    finding.SeverityWarn,
					Scanner:     "systemd",
					Location:    path,
					Description: "Base64 decode in unit — possible obfuscation",
					Detail:      line,
				})
			}
		}

		// Logging suppressed — common evasion technique
		if strings.EqualFold(line, "standardoutput=null") ||
			strings.EqualFold(line, "standarderror=null") {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "systemd",
				Location:    path,
				Description: "Output suppressed — logging evasion indicator",
				Detail:      line,
			})
		}
	}

	// Recently modified unit file
	age := time.Since(info.ModTime())
	if age < recentThreshold {
		findings = append(findings, finding.Finding{
			Severity:    finding.SeverityInfo,
			Scanner:     "systemd",
			Location:    path,
			Description: "Unit file modified recently",
			Detail:      fmt.Sprintf("Modified %s ago (less than 7 days)", age.Round(time.Minute)),
		})
	}

	// No issues — benign
	if len(findings) == 0 {
		findings = append(findings, finding.Finding{
			Severity:    finding.SeverityOK,
			Scanner:     "systemd",
			Location:    path,
			Description: filepath.Base(path),
		})
	}

	return findings
}
