package enrich

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/cerberauth/reportx/evidence"
)

// RedactedValue replaces the value of every redacted header.
const RedactedValue = "***redacted***"

const truncatedSuffix = "... (truncated)"

var defaultRedactedHeaders = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"Set-Cookie",
	"X-Api-Key",
}

// credentialNames are the query parameters and body fields holding a
// credential, compared without case, "_" and "-".
var credentialNames = `(?:access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|api[_-]?key|password|passwd|auth[_-]?token|session[_-]?token|token)`

var (
	credentialQuery = regexp.MustCompile(`(?i)([?&](?:` + credentialNames + `|auth)=)[^&#]+`)
	credentialJSON  = regexp.MustCompile(`(?i)("` + credentialNames + `"\s*:\s*")(?:[^"\\]|\\.)+(")`)
	credentialForm  = regexp.MustCompile(`(?i)((?:^|&)` + credentialNames + `=)[^&\s]+`)
)

func redactQuery(u string) string {
	return credentialQuery.ReplaceAllString(u, "${1}"+RedactedValue)
}

func redactBody(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	body = credentialJSON.ReplaceAll(body, []byte("${1}"+RedactedValue+"${2}"))
	return credentialForm.ReplaceAll(body, []byte("${1}"+RedactedValue))
}

type redactConfig struct {
	headers     map[string]struct{}
	secrets     []string
	maxBodySize int
	disabled    bool
}

// RedactOption customizes RedactCredentials.
type RedactOption func(*redactConfig)

// WithExtraHeaders redacts additional header names, matched case-insensitively.
func WithExtraHeaders(names ...string) RedactOption {
	return func(c *redactConfig) {
		for _, n := range names {
			c.headers[strings.ToLower(n)] = struct{}{}
		}
	}
}

// WithSecrets masks these values wherever they appear: URL, headers and bodies.
// Values shorter than 6 characters are ignored, as they would mask ordinary text.
func WithSecrets(values ...string) RedactOption {
	return func(c *redactConfig) {
		for _, v := range values {
			if len(v) >= 6 {
				c.secrets = append(c.secrets, v)
			}
		}
	}
}

// WithMaxBodySize truncates bodies (and raw request/response dumps) to n bytes,
// appending "... (truncated)". Values of n <= 0 leave bodies untouched.
func WithMaxBodySize(n int) RedactOption {
	return func(c *redactConfig) { c.maxBodySize = n }
}

// WithDisabled turns redaction off, e.g. for local debugging.
func WithDisabled() RedactOption {
	return func(c *redactConfig) { c.disabled = true }
}

// RedactCredentials masks credential headers in ev in place. Header keys are
// kept so the report still shows they were set. Header maps are replaced with
// copies, so maps shared with the caller are not modified.
//
// Credential query parameters of the URL, and credential fields of JSON and
// form bodies, are masked too. Other secrets in a body are kept, so callers
// writing reports to disk or sending them to a remote must handle that risk.
func RedactCredentials(ev *evidence.HTTPEvidence, opts ...RedactOption) {
	if ev == nil {
		return
	}
	cfg := &redactConfig{headers: make(map[string]struct{}, len(defaultRedactedHeaders))}
	for _, h := range defaultRedactedHeaders {
		cfg.headers[strings.ToLower(h)] = struct{}{}
	}
	for _, o := range opts {
		o(cfg)
	}
	if cfg.disabled {
		return
	}
	cfg.maskSecrets(ev)

	ev.RequestHeaders = cfg.redactHeaders(ev.RequestHeaders)
	ev.ResponseHeaders = cfg.redactHeaders(ev.ResponseHeaders)
	ev.RawRequest = cfg.truncateString(cfg.redactRaw(ev.RawRequest))
	ev.RawResponse = cfg.truncateString(cfg.redactRaw(ev.RawResponse))
	ev.RequestURL = redactQuery(ev.RequestURL)
	ev.RequestBody = cfg.truncateBytes(redactBody(ev.RequestBody))
	ev.ResponseBody = cfg.truncateBytes(redactBody(ev.ResponseBody))
	if ev.Baseline != nil {
		baseline := *ev.Baseline
		baseline.Baseline = nil
		RedactCredentials(&baseline, opts...)
		ev.Baseline = &baseline
	}
}

func (c *redactConfig) redactHeaders(h map[string][]string) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, v := range h {
		if _, ok := c.headers[strings.ToLower(k)]; !ok {
			out[k] = v
			continue
		}
		masked := make([]string, len(v))
		for i := range masked {
			masked[i] = RedactedValue
		}
		out[k] = masked
	}
	return out
}

// maskSecrets runs before truncation, which could otherwise cut a secret in two
// and leave its first half.
func (c *redactConfig) maskSecrets(ev *evidence.HTTPEvidence) {
	if len(c.secrets) == 0 {
		return
	}
	// the longest first: one secret can be the start of another
	secrets := slices.Clone(c.secrets)
	slices.SortStableFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]string, 0, 2*len(secrets))
	for _, secret := range secrets {
		pairs = append(pairs, secret, RedactedValue)
		if escaped := url.QueryEscape(secret); escaped != secret {
			pairs = append(pairs, escaped, RedactedValue)
		}
	}
	mask := strings.NewReplacer(pairs...)
	headers := func(h map[string][]string) map[string][]string {
		if h == nil {
			return nil
		}
		out := make(map[string][]string, len(h))
		for name, values := range h {
			masked := make([]string, len(values))
			for i, v := range values {
				masked[i] = mask.Replace(v)
			}
			out[name] = masked
		}
		return out
	}
	body := func(b []byte) []byte {
		if len(b) == 0 {
			return b
		}
		return []byte(mask.Replace(string(b)))
	}
	ev.Summary = mask.Replace(ev.Summary)
	ev.RequestURL = mask.Replace(ev.RequestURL)
	ev.RawRequest = mask.Replace(ev.RawRequest)
	ev.RawResponse = mask.Replace(ev.RawResponse)
	ev.RequestHeaders = headers(ev.RequestHeaders)
	ev.ResponseHeaders = headers(ev.ResponseHeaders)
	ev.RequestBody = body(ev.RequestBody)
	ev.ResponseBody = body(ev.ResponseBody)
}

// redactRaw masks "Name: value" lines of a raw HTTP dump.
func (c *redactConfig) redactRaw(raw string) string {
	if raw == "" {
		return raw
	}
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if _, hit := c.headers[strings.ToLower(strings.TrimSpace(name))]; !hit {
			continue
		}
		cr := ""
		if strings.HasSuffix(line, "\r") {
			cr = "\r"
		}
		lines[i] = name + ": " + RedactedValue + cr
	}
	return strings.Join(lines, "\n")
}

func (c *redactConfig) truncateString(s string) string {
	if c.maxBodySize <= 0 || len(s) <= c.maxBodySize {
		return s
	}
	return s[:c.maxBodySize] + truncatedSuffix
}

func (c *redactConfig) truncateBytes(b []byte) []byte {
	if c.maxBodySize <= 0 || len(b) <= c.maxBodySize {
		return b
	}
	out := make([]byte, 0, c.maxBodySize+len(truncatedSuffix))
	out = append(out, b[:c.maxBodySize]...)
	return append(out, truncatedSuffix...)
}
