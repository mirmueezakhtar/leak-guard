// leak-guard finds secrets in folders, staged changes and git history.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const version = "1.0.0"

const usage = `leak-guard finds passwords, API keys and private keys before they leave your machine.

Usage:
  leak-guard scan [flags] [path]     scan files (default: current folder)
  leak-guard staged [flags] [repo]   scan what is staged for commit
  leak-guard history [flags] [repo]  scan every commit of all branches
  leak-guard install-hook [repo]     run "staged" before each commit
  leak-guard rules                   list the rules

Flags:
  -f text|json|sarif   output format
  -since REF           history: only commits after REF
  -no-color

Exit code: 0 clean, 1 secrets found, 2 error.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	cmd := args[0]
	fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprint(stderr, usage) }
	format := fl.String("f", "text", "")
	since := fl.String("since", "", "")
	noColor := fl.Bool("no-color", false, "")
	if err := fl.Parse(args[1:]); err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		return fail(fmt.Errorf("unknown format %q", *format))
	}
	dir := "."
	if fl.NArg() > 0 {
		dir = fl.Arg(0)
	}
	if fl.NArg() > 1 {
		return fail(errors.New("give one path only, and flags before it"))
	}
	base := dir
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		base = filepath.Dir(dir)
	}
	ig, err := loadIgnore(filepath.Join(base, ".leakguardignore"))
	if err != nil {
		return fail(err)
	}

	start := time.Now()
	var found []Finding
	var n int
	what := "files"
	switch cmd {
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	case "rules":
		for _, x := range rules {
			fmt.Fprintf(stdout, "%-22s %s\n", x.ID, x.Name)
		}
		fmt.Fprintf(stdout, "%-22s %s\n", "secret-file", "File that should not be committed (.env, id_rsa, *.p12, ...)")
		return 0
	case "install-hook":
		p, err := installHook(dir)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "hook written to", p)
		return 0
	case "scan":
		found, n, err = scanDir(dir, ig)
	case "staged":
		found, _, err = scanGit(dir, ig, "diff", "--cached", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", "-U0")
		what = ""
	case "history":
		if strings.HasPrefix(*since, "-") {
			return fail(errors.New("-since needs a commit or branch"))
		}
		list := []string{"log", "-p", "-U0", "--no-color", "--no-ext-diff", "--format=commit%x01%h%x01%an"}
		if *since != "" {
			list = append(list, *since+"..HEAD")
		} else {
			list = append(list, "--all")
		}
		found, n, err = scanGit(dir, ig, list...)
		found = oncePerSecret(found)
		what = "commits"
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		return fail(err)
	}

	switch *format {
	case "json":
		if found == nil {
			found = []Finding{}
		}
		writeJSON(stdout, found)
	case "sarif":
		writeJSON(stdout, sarif(found))
	default:
		writeText(stdout, found, !*noColor && isTerminal(stdout))
		if what != "" {
			fmt.Fprintf(stdout, "%d %s scanned in %s, ", n, what, time.Since(start).Round(time.Millisecond))
		}
		if len(found) == 0 {
			fmt.Fprintln(stdout, "no secrets found")
		} else {
			fmt.Fprintf(stdout, "%d secret(s) found\n", len(found))
		}
		if cmd == "staged" && len(found) > 0 {
			fmt.Fprintln(stdout, "\nCommit stopped. Remove the secret and replace it with a new one if it was ever pushed.\nFalse alarm? Put leak-guard:allow in a comment on that line, or add the fingerprint to .leakguardignore.")
		}
	}
	if len(found) > 0 {
		return 1
	}
	return 0
}

// oncePerSecret keeps the oldest commit for each secret. git log lists the newest first.
func oncePerSecret(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for i := len(in) - 1; i >= 0; i-- {
		if !seen[in[i].Fingerprint] {
			seen[in[i].Fingerprint] = true
			out = append(out, in[i])
		}
	}
	return out
}

func writeText(w io.Writer, found []Finding, color bool) {
	red, dim, off := "", "", ""
	if color {
		red, dim, off = "\033[31m", "\033[2m", "\033[0m"
	}
	for _, f := range found {
		fmt.Fprintf(w, "%s%s:%d%s  %s  %s\n", red, f.File, f.Line, off, f.Name, f.Secret)
		if f.Commit != "" {
			fmt.Fprintf(w, "    commit %s by %s\n", f.Commit, f.Author)
		}
		fmt.Fprintf(w, "    %s%s%s\n", dim, f.Fingerprint, off)
	}
	if len(found) > 0 {
		fmt.Fprintln(w)
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func sarif(found []Finding) any {
	type m = map[string]any
	list := []m{{"id": "secret-file", "shortDescription": m{"text": "File that should not be committed"}}}
	for _, x := range rules {
		list = append(list, m{"id": x.ID, "shortDescription": m{"text": x.Name}})
	}
	results := []m{}
	for _, f := range found {
		results = append(results, m{"ruleId": f.Rule, "level": "error", "message": m{"text": f.Name + " " + f.Secret},
			"partialFingerprints": m{"leakGuard/v1": f.Fingerprint},
			"locations":           []m{{"physicalLocation": m{"artifactLocation": m{"uri": f.File}, "region": m{"startLine": f.Line}}}}})
	}
	return m{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []m{{"tool": m{"driver": m{"name": "leak-guard", "version": version, "informationUri": "https://github.com/mirmueezakhtar/leak-guard", "rules": list}}, "results": results}}}
}

const hookMark = "# installed by leak-guard"

func installHook(dir string) (string, error) {
	pipe, wait, err := runGit(dir, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", err
	}
	raw, _ := io.ReadAll(pipe)
	if err := wait(); err != nil {
		return "", err
	}
	hooks := strings.TrimSpace(string(raw))
	if !filepath.IsAbs(hooks) {
		hooks = filepath.Join(dir, hooks)
	}
	file := filepath.Join(hooks, "pre-commit")
	if old, err := os.ReadFile(file); err == nil && !strings.Contains(string(old), hookMark) {
		return "", fmt.Errorf("%s already exists. Add this line to it yourself: leak-guard staged || exit 1", file)
	}
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		return "", err
	}
	return file, os.WriteFile(file, []byte("#!/bin/sh\n"+hookMark+"\nexec leak-guard staged\n"), 0o755)
}
