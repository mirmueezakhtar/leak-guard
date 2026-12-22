package main

import (
	"math"
	"regexp"
	"strings"
)

// Rule describes one kind of secret. Keywords are a cheap filter: the regex only
// runs on lines that contain one of them, which is what makes the scan fast.
type Rule struct {
	ID       string
	Name     string
	Keywords []string // lowercase
	Re       *regexp.Regexp
	Group    int     // submatch with the secret, 0 for the whole match
	Entropy  float64 // minimum Shannon entropy, 0 for none
}

func r(id, name, pattern string, keywords ...string) Rule {
	return Rule{ID: id, Name: name, Re: regexp.MustCompile(pattern), Keywords: keywords}
}

func (x Rule) group(n int, entropy float64) Rule {
	x.Group, x.Entropy = n, entropy
	return x
}

var rules = []Rule{
	r("private-key", "Private key", `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`, "private key"),
	r("aws-access-key", "AWS access key ID", `\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b`, "akia", "asia", "abia", "acca"),
	r("aws-secret-key", "AWS secret access key", `(?i)aws.{0,20}secret.{0,20}[:=]\s*["']?([A-Za-z0-9/+]{40})\b`, "aws").group(1, 4),
	r("gcp-api-key", "Google API key", `\bAIza[0-9A-Za-z_-]{35}\b`, "aiza"),
	r("gcp-oauth-secret", "Google OAuth client secret", `\bGOCSPX-[0-9A-Za-z_-]{28}\b`, "gocspx-"),
	r("azure-storage", "Azure storage account key", `AccountKey=([A-Za-z0-9+/]{86}==)`, "accountkey=").group(1, 0),
	r("github-token", "GitHub token", `\bgh[pousr]_[A-Za-z0-9]{36,}\b`, "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
	r("github-fine-grained", "GitHub fine-grained token", `\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b`, "github_pat_"),
	r("gitlab-token", "GitLab token", `\bgl(?:pat|ptt|dt|rt|cbt)-[A-Za-z0-9_-]{20,}`, "glpat-", "glptt-", "gldt-", "glrt-", "glcbt-"),
	r("openai-key", "OpenAI API key", `\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}`, "t3blbkfj"),
	r("anthropic-key", "Anthropic API key", `\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}`, "sk-ant-"),
	r("huggingface-token", "Hugging Face token", `\bhf_[A-Za-z0-9]{34,}\b`, "hf_"),
	r("groq-key", "Groq API key", `\bgsk_[A-Za-z0-9]{52}\b`, "gsk_"),
	r("stripe-key", "Stripe live key", `\b[sr]k_live_[0-9A-Za-z]{20,}\b`, "sk_live_", "rk_live_"),
	r("stripe-webhook", "Stripe webhook secret", `\bwhsec_[A-Za-z0-9]{32,}\b`, "whsec_"),
	r("slack-token", "Slack token", `\bxox[abeoprs]-[0-9A-Za-z-]{20,}`, "xox"),
	r("slack-webhook", "Slack webhook", `https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}`, "hooks.slack.com"),
	r("discord-webhook", "Discord webhook", `https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,}`, "/api/webhooks/"),
	r("telegram-bot", "Telegram bot token", `\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b`, ":aa"),
	r("twilio-key", "Twilio API key", `\bSK[0-9a-f]{32}\b`, "sk"),
	r("sendgrid-key", "SendGrid API key", `\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`, "sg."),
	r("mailgun-key", "Mailgun API key", `\bkey-[0-9a-f]{32}\b`, "key-"),
	r("npm-token", "npm token", `\bnpm_[A-Za-z0-9]{36}\b`, "npm_"),
	r("pypi-token", "PyPI token", `\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`, "pypi-ageichlwas5vcmc"),
	r("docker-token", "Docker Hub token", `\bdckr_pat_[A-Za-z0-9_-]{27}\b`, "dckr_pat_"),
	r("digitalocean-token", "DigitalOcean token", `\bdo[opr]_v1_[a-f0-9]{64}\b`, "dop_v1_", "doo_v1_", "dor_v1_"),
	r("shopify-token", "Shopify token", `\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`, "shpat_", "shpca_", "shppa_", "shpss_"),
	r("jwt", "JSON Web Token", `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}`, "eyj"),
	r("supabase-key", "Supabase secret key", `\bsb_secret_[A-Za-z0-9_-]{20,}`, "sb_secret_"),
	r("url-password", "Password in a URL", `\b[a-z][a-z0-9+.-]{2,20}://[^\s:/@"'<>]{1,60}:([^\s:/@"'<>${}]{4,80})@[\w.-]+`, "://").group(1, 0),
	r("generic-secret", "Hardcoded secret", `(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?key)[\w-]{0,20}["']?\s*(?::=|=>|[:=])\s*["'`+"`"+`]([^\s"'`+"`"+`]{12,120})["'`+"`"+`]`,
		"password", "passwd", "pwd", "secret", "token", "key").group(1, 3.3),
}

// Files that should never be in a repo, whatever they contain.
var badFile = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.(?:local|prod|production|dev|development|staging))?|id_(?:rsa|dsa|ecdsa|ed25519)|\.pgpass|\.netrc|\.htpasswd|credentials\.json|terraform\.tfstate|[^/]+\.(?:p12|pfx|jks|keystore|ppk|kdbx))$`)

var placeholder = regexp.MustCompile(`(?i)example|sample|dummy|placeholder|change.?me|your[_-]?|xxxx|\*\*\*|\.\.\.|<[^>]+>|\$\{|\{\{|%\(|process\.env|os\.environ|getenv|^test|_test$|redacted|1234567890|abcdefgh|password|lorem`)

// entropy of a string in bits per character. Random keys are above 3.5, words are below 3.
func entropy(s string) float64 {
	var count [256]int
	for i := 0; i < len(s); i++ {
		count[s[i]]++
	}
	sum, n := 0.0, float64(len(s))
	for _, c := range count {
		if c > 0 {
			p := float64(c) / n
			sum -= p * math.Log2(p)
		}
	}
	return sum
}

func (x *Rule) applies(lower string) bool {
	for _, k := range x.Keywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

// matchLine returns all secrets of one line. A provider rule wins over the generic one for the same text.
func matchLine(line string) []match {
	lower := strings.ToLower(line)
	var out []match
	for i := range rules {
		rule := &rules[i]
		if !rule.applies(lower) {
			continue
		}
		for _, loc := range rule.Re.FindAllStringSubmatchIndex(line, -1) {
			start, end := loc[2*rule.Group], loc[2*rule.Group+1]
			secret := line[start:end]
			if rule.Entropy > 0 && (entropy(secret) < rule.Entropy || !strings.ContainsAny(secret, "0123456789")) {
				continue
			}
			if rule.ID != "private-key" && placeholder.MatchString(secret) {
				continue
			}
			if overlaps(out, start, end) {
				continue
			}
			out = append(out, match{rule, start, end, secret})
		}
	}
	return out
}

type match struct {
	rule       *Rule
	start, end int
	secret     string
}

func overlaps(ms []match, start, end int) bool {
	for _, m := range ms {
		if start < m.end && m.start < end {
			return true
		}
	}
	return false
}

// redact keeps enough to recognise the secret and not enough to use it.
func redact(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	keep := 4
	if len(s) < 16 {
		keep = 2
	}
	return s[:keep] + strings.Repeat("*", 8) + s[len(s)-2:]
}
