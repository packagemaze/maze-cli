package doctor

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
)

const redacted = "[redacted]"

var tokenSecretPattern = regexp.MustCompile(`\bpm_[A-Za-z0-9_-]+\b`)

// redactURL drops the userinfo from a URL so a credential embedded the way pip
// expects (https://__token__:<secret>@host/...) never reaches a report.
// When url.Parse fails or stops early on characters such as # or %, any
// authority-embedded userinfo is still stripped fail-closed before redactText.
func redactURL(value string) string {
	trimmed := strings.TrimSpace(value)
	parsed, err := url.Parse(trimmed)
	if err == nil && parsed.User != nil {
		parsed.User = nil
		return redactText(parsed.String())
	}
	return redactText(redactRawUserinfo(trimmed))
}

func redactRawUserinfo(trimmed string) string {
	prefix := ""
	rest := trimmed
	if schemeIdx := strings.Index(trimmed, "://"); schemeIdx >= 0 {
		prefix = trimmed[:schemeIdx+3]
		rest = trimmed[schemeIdx+3:]
	}
	at := strings.LastIndexByte(rest, '@')
	if at < 0 {
		return trimmed
	}
	// If there is a slash before @, only treat it as userinfo when a colon
	// appears before the slash (e.g. user:pass/word@host or scheme://user:p#ss@host).
	beforeAt := rest[:at]
	slash := strings.IndexByte(beforeAt, '/')
	if slash >= 0 {
		colon := strings.IndexByte(beforeAt, ':')
		if colon < 0 || colon > slash {
			return trimmed
		}
	}
	if prefix == "" && !strings.Contains(beforeAt, ":") {
		return trimmed
	}
	return prefix + rest[at+1:]
}

// redactText removes every PackageMaze Token Secret shape and the exact
// configured Token values (including PyPI HTTP Basic encodings) from text
// destined for stdout or stderr.
func redactText(value string, tokenValues ...string) string {
	result := tokenSecretPattern.ReplaceAllString(value, redacted)
	for _, tokenValue := range tokenValues {
		if secret := strings.TrimSpace(tokenValue); secret != "" {
			result = strings.ReplaceAll(result, secret, redacted)
			basic := base64.StdEncoding.EncodeToString([]byte("__token__:" + secret))
			result = strings.ReplaceAll(result, basic, redacted)
			rawBasic := base64.RawStdEncoding.EncodeToString([]byte("__token__:" + secret))
			if rawBasic != basic {
				result = strings.ReplaceAll(result, rawBasic, redacted)
			}
		}
	}
	return result
}

func containsLiteralTokenSecret(value string) bool {
	return tokenSecretPattern.MatchString(value)
}

func urlHasCredentials(value string) bool {
	trimmed := strings.TrimSpace(value)
	parsed, err := url.Parse(trimmed)
	if err == nil && parsed.User != nil {
		return true
	}
	return redactRawUserinfo(trimmed) != trimmed
}
