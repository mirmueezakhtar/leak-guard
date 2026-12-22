# leak-guard

![tests](https://github.com/mirmueezakhtar/leak-guard/actions/workflows/tests.yml/badge.svg)

A small, fast secret scanner in Go. One binary, no config needed, no dependencies outside the standard library. It checks folders, the changes you are about to commit, and the full git history.

```
$ git commit -m "add payments"
settings.py:2  Stripe live key  sk_l********dc
    settings.py:stripe-key:78a08441f431

1 secret(s) found

Commit stopped. Remove the secret and replace it with a new one if it was ever pushed.
False alarm? Put leak-guard:allow in a comment on that line, or add the fingerprint to .leakguardignore.
```

## Install

```bash
go install github.com/mirmueezakhtar/leak-guard@latest
```

Go 1.22 or newer. Make sure `$(go env GOPATH)/bin` is in your `PATH`.

## Commands

```bash
leak-guard scan                     # current folder
leak-guard staged                   # only what is staged
leak-guard install-hook             # do that before every commit
leak-guard history                  # every commit of every branch
leak-guard history -since main      # commits of this branch, for CI
leak-guard scan -f sarif . > leaks.sarif
leak-guard rules
```

Flags come before the path. Exit code: 0 clean, 1 secrets found, 2 error.

`history` shows each secret once, with the commit that added it. A secret that was deleted later still counts, because everyone who clones the repo has it.

## What it finds

31 rules for provider keys (AWS, Google, Azure, GitHub, GitLab, OpenAI, Anthropic, Hugging Face, Groq, Stripe, Slack, Discord, Telegram, Twilio, SendGrid, npm, PyPI, Docker, DigitalOcean, Shopify, Supabase and more), private keys, JWTs, passwords inside URLs, and hardcoded values like `password = "..."` when they look random.

It also reports files that should not be in a repo at all, such as `.env`, `id_rsa` or `*.p12`. A `.env` that git already ignores is fine and not reported.

Placeholders (`your-api-key`, `${TOKEN}`, `os.environ[...]`) are skipped. Secrets are never printed in full.

## False alarms

- One line: put `leak-guard:allow` in a comment.
- Files and folders: add globs to `.leakguardignore`, for example `*.md` or `testdata/`.
- One finding: copy its fingerprint into `.leakguardignore`. It contains the file, the rule and a hash of the secret, but no line number, so it survives when the code moves.

## Why it is fast

Most lines have no secret, so the work is in rejecting them quickly. Every rule has one or more plain keywords (`akia`, `ghp_`, `://`) and the regular expression only runs when a keyword is in the line. Files are read by one worker per CPU. On my test machine with 2 cores, 1,324 files of the Python library take about 0.6 seconds. A normal project is done before you notice.

Git output is read as a stream, so `history` does not need much memory on large repos.

## leak-guard, secret-guard or gitleaks?

| | leak-guard | [secret-guard](https://github.com/mirmueezakhtar/secret-guard) | [gitleaks](https://github.com/gitleaks/gitleaks) |
|---|---|---|---|
| Language | Go, single binary | Python | Go, single binary |
| Rules | 31 | 121 | 150+ |
| Own rules by config | no | no | yes |
| Good for | quick hook without Python | Python projects, `pre-commit` framework | teams that need everything |

secret-guard is my other project. I wrote this one to learn Go and to see how small and fast such a tool can be. For a company, take gitleaks.

## Limitations

- It does not check if a key is still active.
- Secrets split over several lines or encoded in Base64 are missed.
- Files over 5 MB and lines over 4,000 characters are skipped.

If it finds a real key: revoke it first, then clean up. Deleting the line is not enough.

## Tests

```bash
go test ./...
```

CI runs them on Linux, macOS and Windows.

## License

MIT
