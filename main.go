// persistence-scanner — Linux persistence mechanism hunter.
//
// Scans systemd units, cron jobs, shell profiles, and legacy startup scripts
// for indicators of malicious persistence.  Runs without root on most checks;
// some files (e.g. /var/spool/cron/crontabs) require root to read.
//
// Usage:
//
//	sudo ./persistence-scanner [flags]
//
// Flags:
//
//	--only     Comma-separated list of scanners to run: systemd,cron,profiles,legacy
//	--all      Show OK (clean) findings in addition to WARN and INFO
//	--no-color Disable ANSI colour output (useful in CI or when piping)
//	--version  Print version and exit
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/NullAILab/nullai-persistence-scanner/pkg/finding"
	"github.com/NullAILab/nullai-persistence-scanner/pkg/scanner"
)

const version = "1.0.0"

func main() {
	var (
		only    = flag.String("only", "", "Comma-separated scanners to run: systemd,cron,profiles,legacy")
		showAll = flag.Bool("all", false, "Show OK (clean) findings as well as warnings")
		noColor = flag.Bool("no-color", false, "Disable ANSI colour output")
		ver     = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *ver {
		fmt.Printf("persistence-scanner %s — NullAI Lab\n", version)
		os.Exit(0)
	}

	dirs := scanner.DefaultDirs()

	allScanners := []scanner.Scanner{
		scanner.SystemdScanner{},
		scanner.CronScanner{},
		scanner.ProfileScanner{},
		scanner.LegacyScanner{},
	}

	active := allScanners
	if *only != "" {
		selected := strings.Split(*only, ",")
		active = nil
		for _, s := range allScanners {
			for _, sel := range selected {
				if strings.EqualFold(s.Name(), strings.TrimSpace(sel)) {
					active = append(active, s)
					break
				}
			}
		}
		if len(active) == 0 {
			fmt.Fprintf(os.Stderr, "error: no valid scanner names in --only %q\n", *only)
			fmt.Fprintln(os.Stderr, "valid names: systemd, cron, profiles, legacy")
			os.Exit(1)
		}
	}

	useColor := !*noColor && isTerminal()

	printHeader(active)

	findings := scanner.RunAll(active, dirs)

	// Sort: WARN first, then INFO, then OK
	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Severity > findings[j].Severity
	})

	warnCount, infoCount := 0, 0
	for _, f := range findings {
		if f.IsWarn() {
			warnCount++
		} else if f.IsInfo() {
			infoCount++
		}
		if !*showAll && f.Severity == finding.SeverityOK {
			continue
		}
		printFinding(f, useColor)
	}

	fmt.Println()
	printSummary(warnCount, infoCount, useColor)

	if warnCount > 0 {
		os.Exit(2) // non-zero exit so CI pipelines can detect findings
	}
}

func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func printHeader(scanners []scanner.Scanner) {
	names := make([]string, len(scanners))
	for i, s := range scanners {
		names[i] = s.Name()
	}
	fmt.Printf("\n[*] Linux Persistence Scanner %s — NullAI Lab\n", version)
	fmt.Printf("[*] Scanning: %s\n\n", strings.Join(names, ", "))
}

func printFinding(f finding.Finding, useColor bool) {
	var prefix string
	switch f.Severity {
	case finding.SeverityWarn:
		if useColor {
			prefix = "\033[31m[WARN]\033[0m"
		} else {
			prefix = "[WARN]"
		}
	case finding.SeverityInfo:
		if useColor {
			prefix = "\033[33m[INFO]\033[0m"
		} else {
			prefix = "[INFO]"
		}
	default: // OK
		if useColor {
			prefix = "\033[32m[ OK ]\033[0m"
		} else {
			prefix = "[ OK ]"
		}
	}

	fmt.Printf("  %s  %s — %s\n", prefix, f.Location, f.Description)
	if f.Detail != "" {
		fmt.Printf("         %s\n", f.Detail)
	}
}

func printSummary(warnCount, infoCount int, useColor bool) {
	fmt.Println(strings.Repeat("─", 60))
	if useColor && warnCount > 0 {
		fmt.Printf("  \033[31m[!] SUSPICIOUS FINDINGS: %d\033[0m", warnCount)
	} else {
		fmt.Printf("  [!] SUSPICIOUS FINDINGS: %d", warnCount)
	}
	if infoCount > 0 {
		fmt.Printf("  |  INFO: %d", infoCount)
	}
	fmt.Println()
	if warnCount == 0 {
		fmt.Println("  No suspicious persistence entries found.")
	} else {
		fmt.Println("  Review the WARN entries above and investigate.")
	}
	fmt.Println()
}
