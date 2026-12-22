package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const maxFile = 5 << 20 // larger text files are data dumps, not code
const maxLine = 4000    // minified code

// Finding is one secret in one place.
type Finding struct {
	Rule        string `json:"rule"`
	Name        string `json:"name"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Secret      string `json:"secret"` // redacted
	Commit      string `json:"commit,omitempty"`
	Author      string `json:"author,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

func newFinding(m match, file string, line int) Finding {
	sum := sha256.Sum256([]byte(m.secret))
	return Finding{Rule: m.rule.ID, Name: m.rule.Name, File: file, Line: line, Secret: redact(m.secret),
		// no line number in it, so moving code does not make an accepted finding new again
		Fingerprint: file + ":" + m.rule.ID + ":" + hex.EncodeToString(sum[:6])}
}

func fileFinding(file string) Finding {
	return Finding{Rule: "secret-file", Name: "File that should not be committed", File: file, Line: 1, Fingerprint: file + ":secret-file"}
}

func allowed(line string) bool { return strings.Contains(line, "leak-guard:allow") }

func scanBytes(data []byte, file string) []Finding {
	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 { // binary
		return nil
	}
	var out []Finding
	for n := 1; len(data) > 0; n++ {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		if len(line) < 8 || len(line) > maxLine {
			continue
		}
		s := string(line)
		if allowed(s) {
			continue
		}
		for _, m := range matchLine(s) {
			out = append(out, newFinding(m, file, n))
		}
	}
	return out
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true, "dist": true, "build": true, "target": true, ".next": true, ".terraform": true}
var skipExt = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".pdf": true, ".zip": true, ".gz": true, ".jar": true, ".exe": true, ".dll": true, ".so": true, ".woff": true, ".woff2": true, ".ttf": true, ".mp4": true, ".mp3": true, ".svg": true, ".map": true, ".sum": true}
var skipNames = map[string]bool{"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "Cargo.lock": true, "poetry.lock": true, "uv.lock": true, "composer.lock": true}

// Ignore holds the lines of .leakguardignore: path globs, folders ending in / and fingerprints.
type Ignore struct {
	globs  []string
	prints map[string]bool
}

func loadIgnore(file string) (Ignore, error) {
	ig := Ignore{prints: map[string]bool{}}
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return ig, nil
	}
	if err != nil {
		return ig, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.Contains(line, ":"):
			ig.prints[line] = true
		default:
			ig.globs = append(ig.globs, line)
		}
	}
	return ig, nil
}

func (ig Ignore) skip(file string) bool {
	for _, g := range ig.globs {
		if dir, ok := strings.CutSuffix(g, "/"); ok {
			if strings.HasPrefix(file, dir+"/") || strings.Contains(file, "/"+dir+"/") {
				return true
			}
			continue
		}
		if ok, _ := path.Match(g, file); ok {
			return true
		}
		if ok, _ := path.Match(g, path.Base(file)); ok {
			return true
		}
	}
	return false
}

func (ig Ignore) filter(in []Finding) []Finding {
	out := in[:0]
	for _, f := range in {
		if !ig.prints[f.Fingerprint] && !ig.skip(f.File) {
			out = append(out, f)
		}
	}
	return out
}

func skipFile(name string) bool {
	return skipNames[path.Base(name)] || skipExt[strings.ToLower(path.Ext(name))] || strings.Contains(path.Base(name), ".min.")
}

// scanDir reads files with one worker per CPU.
func scanDir(root string, ig Ignore) ([]Finding, int, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, 0, err
	}
	base := root
	if !info.IsDir() {
		base = filepath.Dir(root)
	}
	jobs := make(chan string, 256)
	var mu sync.Mutex
	var out []Finding
	var wg sync.WaitGroup
	files := 0
	for i := 0; i < runtime.NumCPU(); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				rel, _ := filepath.Rel(base, p)
				rel = filepath.ToSlash(rel)
				var found []Finding
				if badFile.MatchString(rel) && !gitIgnored(base, rel) {
					found = append(found, fileFinding(rel))
				}
				if data, err := os.ReadFile(p); err == nil {
					found = append(found, scanBytes(data, rel)...)
				}
				mu.Lock()
				files++
				out = append(out, found...)
				mu.Unlock()
			}
		}()
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir // no permission, keep going
			}
			return nil
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(base, p)
		if rel = filepath.ToSlash(rel); skipFile(rel) || ig.skip(rel) {
			return nil
		}
		if fi, err := d.Info(); err != nil || fi.Size() > maxFile {
			return nil
		}
		jobs <- p
		return nil
	})
	close(jobs)
	wg.Wait()
	out = ig.filter(out)
	sortFindings(out)
	return out, files, err
}

// gitIgnored: an .env that git ignores is fine, that is how it should be.
func gitIgnored(dir, file string) bool {
	return exec.Command("git", "-C", dir, "check-ignore", "-q", "--", file).Run() == nil
}

func sortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].File != f[j].File {
			return f[i].File < f[j].File
		}
		return f[i].Line < f[j].Line
	})
}

// scanDiff reads `git diff` or `git log -p` output and checks only added lines.
func scanDiff(in io.Reader) ([]Finding, int, error) {
	var out []Finding
	var file, commit, author string
	line, left, commits := 0, 0, 0
	oldLeft := 0
	rd := bufio.NewReaderSize(in, 1<<16)
	for {
		raw, err := rd.ReadString('\n')
		if raw == "" && err != nil {
			if err == io.EOF {
				err = nil
			}
			return out, commits, err
		}
		s := strings.TrimRight(raw, "\r\n")
		if left > 0 || oldLeft > 0 { // inside a hunk, so a line like "+++ x" is content
			switch {
			case strings.HasPrefix(s, "+"):
				if len(s) > 8 && len(s) < maxLine && !skipFile(file) && !allowed(s) {
					for _, m := range matchLine(s[1:]) {
						f := newFinding(m, file, line)
						f.Commit, f.Author = commit, author
						out = append(out, f)
					}
				}
				line++
				left--
			case strings.HasPrefix(s, "-"):
				oldLeft--
			case strings.HasPrefix(s, "\\"):
			default:
				line++
				left--
				oldLeft--
			}
			continue
		}
		switch {
		case strings.HasPrefix(s, "commit\x01"): // our own --format
			if p := strings.Split(s, "\x01"); len(p) == 3 {
				commit, author = p[1], p[2]
				commits++
			}
		case strings.HasPrefix(s, "+++ "):
			file = strings.TrimSuffix(strings.TrimPrefix(strings.Trim(s[4:], `"`), "b/"), "\t")
			if file != "/dev/null" && badFile.MatchString(file) {
				f := fileFinding(file)
				f.Commit, f.Author = commit, author
				out = append(out, f)
			}
		case strings.HasPrefix(s, "@@ "):
			oldLeft, _, _ = hunk(s, '-')
			left, line, _ = hunk(s, '+')
		}
	}
}

// hunk reads "@@ -a,b +c,d @@" and returns (count, start) of one side.
func hunk(s string, side byte) (count, start int, err error) {
	i := strings.IndexByte(s[3:], side)
	if i < 0 {
		return 0, 0, errors.New("bad hunk")
	}
	part, _, _ := strings.Cut(s[3+i+1:], " ")
	a, b, has := strings.Cut(part, ",")
	start, err = strconv.Atoi(a)
	count = 1
	if has {
		count, err = strconv.Atoi(b)
	}
	return
}

func runGit(dir string, args ...string) (io.ReadCloser, func() error, error) {
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "core.quotepath=off"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("can not run git: %w", err)
	}
	return pipe, func() error {
		if err := cmd.Wait(); err != nil {
			return errors.New(strings.TrimSpace(stderr.String()))
		}
		return nil
	}, nil
}

func scanGit(dir string, ig Ignore, args ...string) ([]Finding, int, error) {
	pipe, wait, err := runGit(dir, args...)
	if err != nil {
		return nil, 0, err
	}
	out, n, err := scanDiff(pipe)
	if werr := wait(); err == nil {
		err = werr
	}
	return ig.filter(out), n, err
}
