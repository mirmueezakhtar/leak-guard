package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Fake secrets are put together at run time, so this file does not trigger scanners, ours included.
var (
	aws    = "AK" + "IAQ3EGRIVN5WTLK2MD"
	github = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
	stripe = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
	random = "q8Zr2LmV9xTb4WnK"
)

func ids(line string) string {
	var out []string
	for _, m := range matchLine(line) {
		out = append(out, m.rule.ID)
	}
	return strings.Join(out, ",")
}

func TestRules(t *testing.T) {
	cases := map[string]string{
		"key = " + aws:                             "aws-access-key",
		"token: " + github:                         "github-token",
		`STRIPE = "` + stripe + `"`:                "stripe-key",
		"-----BEGIN OPENSSH " + "PRIVATE KEY-----": "private-key",
		`api_key = "` + random + `"`:               "generic-secret",
		`"client_secret": "` + random + `"`:        "generic-secret",
		`password := "` + random + `"`:             "generic-secret",
		"postgres://app:" + "S3cr3tPw@db.local/x":  "url-password",
		// nothing to report
		`password = "correct horse battery"`:        "",
		`api_key = "your-api-key-goes-here1"`:       "",
		`api_key = os.environ["API_KEY_2024_PROD"]`: "",
		`token = "${CI_JOB_TOKEN_1234}"`:            "",
		"postgres://app:${DB_PASS}@db.local/x":      "",
		`keyboard = "qwerty-layout"`:                "",
		"https://example.com/a:b@c":                 "",
		"var tokenizer = NewTokenizer(input)":       "",
	}
	for line, want := range cases {
		if got := ids(line); got != want {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}

func TestEveryRuleHasLowercaseKeywordsAndUniqueID(t *testing.T) {
	seen := map[string]bool{}
	for _, x := range rules {
		if seen[x.ID] || len(x.Keywords) == 0 {
			t.Errorf("rule %s is repeated or has no keyword", x.ID)
		}
		seen[x.ID] = true
		for _, k := range x.Keywords {
			if k != strings.ToLower(k) {
				t.Errorf("%s: keyword %q must be lowercase", x.ID, k)
			}
		}
	}
}

func TestRedact(t *testing.T) {
	if s := redact(github); strings.Contains(s, "C3d4") || !strings.HasPrefix(s, "ghp_") {
		t.Error(s)
	}
	if redact("short") != "*****" {
		t.Error("short secrets must be hidden completely")
	}
}

func TestScanBytesLinesAndAllow(t *testing.T) {
	text := "a\r\nkey = " + aws + "\r\nkey = " + aws + " # leak-guard:allow\nlast " + github
	f := scanBytes([]byte(text), "x.txt")
	if len(f) != 2 || f[0].Line != 2 || f[1].Line != 4 {
		t.Fatalf("%+v", f)
	}
	if scanBytes([]byte("\x00"+aws), "x") != nil {
		t.Error("binary files must be skipped")
	}
}

func TestScanDiffOnlyAddedLines(t *testing.T) {
	diff := "diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n@@ -3,1 +3,2 @@\n-old = \"" + aws + "\"\n+++ x\n+new = \"" + stripe + "\"\n" +
		"diff --git a/.env b/.env\nnew file mode 100644\n--- /dev/null\n+++ b/.env\n@@ -0,0 +1 @@\n+A=1\n"
	f, _, err := scanDiff(strings.NewReader(diff))
	if err != nil || len(f) != 2 {
		t.Fatalf("%v %+v", err, f)
	}
	if f[0].Rule != "stripe-key" || f[0].Line != 4 || f[1].Rule != "secret-file" {
		t.Errorf("%+v", f)
	}
}

func TestIgnore(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".leakguardignore")
	os.WriteFile(file, []byte("# comment\n*.md\ntestdata/\na.go:aws-access-key:123\n"), 0o644)
	ig, err := loadIgnore(file)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"docs/a.md": true, "testdata/x": true, "a/testdata/x": true, "a.go": false, "mytestdata/x": false} {
		if ig.skip(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	if got := ig.filter([]Finding{{Fingerprint: "a.go:aws-access-key:123"}, {Fingerprint: "other"}}); len(got) != 1 {
		t.Errorf("%+v", got)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %s", args, out)
	}
	return string(out)
}

func call(args ...string) (int, string) {
	var out, errs bytes.Buffer
	code := run(args, &out, &errs)
	return code, out.String() + errs.String()
}

func TestWithRealRepo(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "init", "-q", "-b", "main")
	write("app.py", "x = 1\n")
	write(".gitignore", ".env\nnode_modules/\n")
	write(".env", "A=1\n")
	write("node_modules/x/a.js", "k = '"+aws+"'\n")
	if code, out := call("scan", dir); code != 0 || !strings.Contains(out, "2 files") && !strings.Contains(out, "3 files") {
		t.Fatalf("clean repo: %d %s", code, out)
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "one")

	write("app.py", "x = 1\nkey = '"+stripe+"'\n")
	git(t, dir, "add", ".")
	code, out := call("staged", dir)
	if code != 1 || !strings.Contains(out, "app.py:2") || !strings.Contains(out, "Commit stopped") || strings.Contains(out, stripe) {
		t.Fatalf("staged: %d %s", code, out)
	}
	git(t, dir, "commit", "-qm", "two")
	write("app.py", "x = 1\n")
	git(t, dir, "commit", "-qam", "remove it")

	if code, _ := call("scan", dir); code != 0 {
		t.Error("the file is clean again")
	}
	code, out = call("history", "-f", "json", dir)
	var found []Finding
	if err := json.Unmarshal([]byte(out), &found); err != nil || code != 1 || len(found) != 1 || found[0].Commit == "" {
		t.Fatalf("history: %d %v %s", code, err, out)
	}
	if code, _ := call("history", "-since", "HEAD~1", dir); code != 0 {
		t.Error("the last commit adds no secret")
	}
	write(".leakguardignore", found[0].Fingerprint+"\n")
	if code, out := call("history", dir); code != 0 {
		t.Error("fingerprint should be ignored:", out)
	}
}

func TestInstallHook(t *testing.T) {
	dir := t.TempDir()
	if code, _ := call("install-hook", dir); code != 2 {
		t.Error("not a repo, should fail")
	}
	git(t, dir, "init", "-q")
	for i := 0; i < 2; i++ { // a second run is fine
		if code, out := call("install-hook", dir); code != 0 {
			t.Fatal(out)
		}
	}
	hook := filepath.Join(dir, ".git/hooks/pre-commit")
	os.WriteFile(hook, []byte("#!/bin/sh\nmake lint\n"), 0o755)
	if code, out := call("install-hook", dir); code != 2 || !strings.Contains(out, "already exists") {
		t.Error("must not overwrite someone else's hook")
	}
}

func TestOutputsAndErrors(t *testing.T) {
	dir := t.TempDir()
	if _, out := call("scan", "-f", "json", dir); strings.TrimSpace(out) != "[]" {
		t.Errorf("empty json: %q", out)
	}
	os.WriteFile(filepath.Join(dir, "id_rsa"), []byte("x"), 0o600)
	if code, out := call("scan", "-f", "sarif", dir); code != 1 || !strings.Contains(out, `"ruleId": "secret-file"`) {
		t.Errorf("sarif: %d %s", code, out)
	}
	for _, args := range [][]string{{"nope"}, {"scan", "/no/such/dir"}, {"scan", "-f", "xml"}, {"scan", "a", "b"}, {"history", dir}} {
		if code, _ := call(args...); code != 2 {
			t.Errorf("%v should give exit code 2", args)
		}
	}
}

func BenchmarkMatchLine(b *testing.B) {
	line := `    func handler(w http.ResponseWriter, req *http.Request) { // returns the user profile`
	for i := 0; i < b.N; i++ {
		matchLine(line)
	}
}
