# Architecture Notes — Linux Persistence Scanner

## Package layout

```
main.go            ← CLI: flags, output formatting, exit codes
pkg/finding/       ← Finding struct and Severity enum (shared by all scanners)
pkg/scanner/       ← Scanner interface, Dirs config, and four scanner modules
```

The `finding` package is intentionally minimal — a struct and a stringer.
Keeping it separate prevents import cycles if a future scanner needs to
import another scanner's helper functions.

## Dirs struct — testability

Every scanner reads from paths defined in `Dirs` rather than hard-coded
globals.  `DefaultDirs()` returns production paths.  Tests call each scanner
with a `Dirs` pointing to `t.TempDir()` directories containing synthetic files.

This pattern means:
- No root access required to run the test suite
- No risk of tests reading or modifying real system state
- Tests are deterministic across any Linux/macOS/Windows host

## Scanner interface

```go
type Scanner interface {
    Name() string
    Scan(dirs Dirs) []finding.Finding
}
```

`RunAll` iterates the slice and concatenates findings.  Adding a new scanner
requires only implementing this interface and adding it to the `allScanners`
slice in `main.go`.

## Shared heuristic patterns

`suspiciousPaths` and `suspiciousCmds` are package-level slices in `scanner.go`
accessible to all scanner files in the same package.  This avoids repetition
and ensures consistent detection rules across systemd, cron, profile, and
legacy scanners.

`containsFold` performs a case-insensitive substring check using manual
byte comparison (no `strings` import needed in the scanner.go helpers).

## Severity levels and exit codes

| Severity | Meaning | CLI exit code |
|----------|---------|---------------|
| OK       | Benign, expected | 0 |
| INFO     | Worth noting (e.g. recently modified) | 0 |
| WARN     | Suspicious — investigate | 2 |

Exit code 2 (not 1) is used for suspicious findings so that a non-zero
exit can be distinguished from a crash (exit code 1).  CI pipelines can
use `if [ $? -eq 2 ]; then alert; fi`.

## recentThreshold variable

The 7-day recency threshold in `systemd.go` is a `var` (not `const`) so tests
can override it to 0, verifying that old units are not falsely flagged.

## False positive considerations

- `nc ` (with trailing space) avoids matching `cancel`, `include`, `since`
- Comment lines (`#`) and blank lines are skipped in all file scanners
- Variable assignment lines in crontabs (`SHELL=/bin/bash`) are skipped
- `/dev/` alone is not flagged — only the specific writable paths `/dev/shm/`
  and `/run/shm/` are in the suspicious path list

## Platform

Targets Linux.  The scanner reads text files using `bufio.Scanner` which
handles LF and CRLF line endings, making it buildable and testable on
Windows without special handling.
