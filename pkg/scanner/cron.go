package scanner

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullAILab/nullai-persistence-scanner/pkg/finding"
)

// CronScanner checks system and per-user crontabs for suspicious entries.
//
// MITRE ATT&CK: T1053.003 — Scheduled Task/Job: Cron
type CronScanner struct{}

// Name implements Scanner.
func (CronScanner) Name() string { return "cron" }

// Scan implements Scanner.
func (CronScanner) Scan(dirs Dirs) []finding.Finding {
	var findings []finding.Finding

	for _, path := range dirs.Cron {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.IsDir() {
			entries, err := os.ReadDir(path)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() {
					findings = append(findings, scanCronFile(filepath.Join(path, e.Name()))...)
				}
			}
		} else {
			findings = append(findings, scanCronFile(path)...)
		}
	}

	// Per-user crontabs directory
	if dirs.CronUser != "" {
		entries, err := os.ReadDir(dirs.CronUser)
		if err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					findings = append(findings, scanCronFile(filepath.Join(dirs.CronUser, e.Name()))...)
				}
			}
		}
	}

	return findings
}

// scanCronFile analyses a single crontab file for suspicious entries.
func scanCronFile(path string) []finding.Finding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var findings []finding.Finding
	hasSuspicious := false

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Skip variable assignment lines (e.g. SHELL=/bin/bash, MAILTO="")
		if !strings.Contains(line, " ") && strings.Contains(line, "=") {
			continue
		}

		if p, ok := containsSuspiciousPath(line); ok {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "cron",
				Location:    path,
				Description: "Cron job references suspicious path (" + p + ")",
				Detail:      line,
			})
			hasSuspicious = true
		}

		// Download-and-execute: curl|wget piped into a shell
		lower := strings.ToLower(line)
		if (strings.Contains(lower, "curl") || strings.Contains(lower, "wget")) &&
			(strings.Contains(lower, "bash") || strings.Contains(lower, "sh")) {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "cron",
				Location:    path,
				Description: "Download-and-execute pattern in cron",
				Detail:      line,
			})
			hasSuspicious = true
		}

		// Base64 obfuscation
		if strings.Contains(lower, "base64") {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "cron",
				Location:    path,
				Description: "Base64 decode in cron — possible obfuscation",
				Detail:      line,
			})
			hasSuspicious = true
		}

		// Reverse shell patterns
		if strings.Contains(lower, "bash -i") || strings.Contains(lower, "/dev/tcp") {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "cron",
				Location:    path,
				Description: "Reverse shell pattern in cron",
				Detail:      line,
			})
			hasSuspicious = true
		}
	}

	if !hasSuspicious {
		findings = append(findings, finding.Finding{
			Severity:    finding.SeverityOK,
			Scanner:     "cron",
			Location:    path,
			Description: filepath.Base(path),
		})
	}
	return findings
}
