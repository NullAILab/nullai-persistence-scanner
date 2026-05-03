package scanner

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullAILab/nullai-persistence-scanner/pkg/finding"
)

// ProfileScanner checks shell initialisation files for injected commands.
//
// MITRE ATT&CK: T1546.004 — Event Triggered Execution: Unix Shell Configuration Modification
type ProfileScanner struct{}

// Name implements Scanner.
func (ProfileScanner) Name() string { return "profiles" }

// profileChecks maps a string pattern to its human-readable label.
// Checked in order — first match wins for a given line.
var profileChecks = []struct {
	pattern string
	label   string
}{
	{"curl ", "Network download in shell profile"},
	{"wget ", "Network download in shell profile"},
	{"base64 -d", "Base64 decode in shell profile — possible obfuscation"},
	{"base64 --decode", "Base64 decode in shell profile — possible obfuscation"},
	{"bash -i", "Interactive shell spawn — possible reverse shell"},
	{"sh -i", "Interactive shell spawn — possible reverse shell"},
	{"/dev/tcp/", "TCP redirection — possible reverse shell"},
	{"nc ", "Netcat invocation — possible reverse shell"},
	{"ncat ", "Ncat invocation — possible reverse shell"},
	{"LD_PRELOAD", "LD_PRELOAD set in shell profile — library injection risk"},
}

// Scan implements Scanner.
func (ProfileScanner) Scan(dirs Dirs) []finding.Finding {
	var findings []finding.Finding

	for _, path := range dirs.Profiles {
		findings = append(findings, scanProfileFile(path)...)
	}

	for _, dir := range dirs.ProfileDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				findings = append(findings, scanProfileFile(filepath.Join(dir, e.Name()))...)
			}
		}
	}

	return findings
}

// scanProfileFile inspects a single shell init file.
func scanProfileFile(path string) []finding.Finding {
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
		for _, check := range profileChecks {
			if strings.Contains(line, check.pattern) {
				findings = append(findings, finding.Finding{
					Severity:    finding.SeverityWarn,
					Scanner:     "profiles",
					Location:    path,
					Description: check.label,
					Detail:      line,
				})
				hasSuspicious = true
				break // one finding per line
			}
		}
	}

	if !hasSuspicious {
		findings = append(findings, finding.Finding{
			Severity:    finding.SeverityOK,
			Scanner:     "profiles",
			Location:    path,
			Description: filepath.Base(path),
		})
	}
	return findings
}
