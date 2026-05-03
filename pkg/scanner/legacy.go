package scanner

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullAILab/nullai-persistence-scanner/pkg/finding"
)

// LegacyScanner checks SysV init scripts, rc.local, and LD_PRELOAD configuration
// for indicators of persistence.
//
// MITRE ATT&CK:
//   - T1037.004 — Boot or Logon Initialization Scripts: RC Scripts
//   - T1574.006 — Hijack Execution Flow: Dynamic Linker Hijacking
type LegacyScanner struct{}

// Name implements Scanner.
func (LegacyScanner) Name() string { return "legacy" }

// Scan implements Scanner.
func (LegacyScanner) Scan(dirs Dirs) []finding.Finding {
	var findings []finding.Finding

	// rc.local
	if dirs.RcLocal != "" {
		findings = append(findings, scanLegacyScript(dirs.RcLocal)...)
	}

	// SysV init.d
	if dirs.InitD != "" {
		entries, err := os.ReadDir(dirs.InitD)
		if err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					findings = append(findings, scanLegacyScript(filepath.Join(dirs.InitD, e.Name()))...)
				}
			}
		}
	}

	// ld.so.preload — legitimate software almost never uses this file.
	// Its presence is itself informational; non-empty content is suspicious.
	if dirs.LdPreload != "" {
		findings = append(findings, scanLdPreload(dirs.LdPreload)...)
	}

	return findings
}

// scanLegacyScript analyses rc.local or an init.d script for suspicious entries.
func scanLegacyScript(path string) []finding.Finding {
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

		if p, ok := containsSuspiciousPath(line); ok {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "legacy",
				Location:    path,
				Description: "Suspicious path in startup script (" + p + ")",
				Detail:      line,
			})
			hasSuspicious = true
		}
		if _, ok := containsSuspiciousCmd(line); ok {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "legacy",
				Location:    path,
				Description: "Suspicious command in startup script",
				Detail:      line,
			})
			hasSuspicious = true
		}
		if strings.Contains(strings.ToLower(line), "base64") {
			findings = append(findings, finding.Finding{
				Severity:    finding.SeverityWarn,
				Scanner:     "legacy",
				Location:    path,
				Description: "Base64 decode in startup script — possible obfuscation",
				Detail:      line,
			})
			hasSuspicious = true
		}
	}

	if !hasSuspicious {
		findings = append(findings, finding.Finding{
			Severity:    finding.SeverityOK,
			Scanner:     "legacy",
			Location:    path,
			Description: filepath.Base(path),
		})
	}
	return findings
}

// scanLdPreload checks /etc/ld.so.preload for entries.
// Any non-empty content is flagged as suspicious — legitimate software virtually
// never uses this file; rootkits and implants commonly abuse it.
func scanLdPreload(path string) []finding.Finding {
	content, err := os.ReadFile(path)
	if err != nil {
		// File does not exist — that is the expected, safe state
		return nil
	}

	trimmed := strings.TrimSpace(string(content))
	if trimmed == "" {
		return []finding.Finding{{
			Severity:    finding.SeverityOK,
			Scanner:     "legacy",
			Location:    path,
			Description: "ld.so.preload is empty",
		}}
	}

	return []finding.Finding{{
		Severity:    finding.SeverityWarn,
		Scanner:     "legacy",
		Location:    path,
		Description: "ld.so.preload is populated — shared library injection risk",
		Detail:      trimmed,
	}}
}
