package dedup

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"net/url"
	"strings"

	"github.com/cerberauth/reportx"
)

func Fingerprint(f *reportx.Finding) string {
	cweID := normalizeField(f.CWEID)
	normalURL := normalizeURL(f.URL)
	param := normalizeField(f.Parameter)

	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s", cweID, normalURL, param)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// Deduplicate keeps one finding per fingerprint, at the position of the first
// one. Among duplicates of the same status it keeps the most confident (see
// reportx.Confidence.Compare), with its own severity, then the most severe of
// the equally confident ones, then the first. Duplicates whose status differs
// from the one kept are dropped.
func Deduplicate(findings []reportx.Finding) []reportx.Finding {
	out := make([]reportx.Finding, 0, len(findings))
	seen := make(map[string]int, len(findings))
	for _, f := range findings {
		if f.FingerprintHash == "" {
			f.FingerprintHash = Fingerprint(&f)
		}
		if i, ok := seen[f.FingerprintHash]; ok {
			if preferred(&f, &out[i]) {
				out[i] = f
			}
			continue
		}
		seen[f.FingerprintHash] = len(out)
		out = append(out, f)
	}
	return out
}

func preferred(f, kept *reportx.Finding) bool {
	if f.Status != kept.Status {
		return false
	}
	return cmp.Or(f.Confidence.Compare(kept.Confidence), f.Severity.Compare(kept.Severity)) > 0
}

func normalizeURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || rawURL == "" {
		return strings.ToLower(strings.TrimRight(rawURL, "/"))
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Host = strings.ToLower(u.Host)
	u.Scheme = strings.ToLower(u.Scheme)
	result := u.String()
	if len(u.Path) > 1 {
		result = strings.TrimRight(result, "/")
	}
	return result
}

func normalizeField(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
