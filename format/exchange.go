package format

import (
	"fmt"
	"strings"

	"github.com/cerberauth/reportx/evidence"
)

func headerLines(headers map[string][]string) string {
	var b strings.Builder
	for _, name := range sortedKeys(headers) {
		for _, value := range headers[name] {
			fmt.Fprintf(&b, "%s: %s\n", name, value)
		}
	}
	return b.String()
}

func writeTextExchange(b *strings.Builder, label string, ev *evidence.HTTPEvidence) {
	var lines []string
	if ev.Summary != "" {
		lines = append(lines, ev.Summary)
	}
	if ev.RequestMethod != "" || ev.RequestURL != "" {
		lines = append(lines, strings.TrimSpace(ev.RequestMethod+" "+ev.RequestURL))
	}
	if ev.ResponseStatus != 0 {
		lines = append(lines, fmt.Sprintf("HTTP %d", ev.ResponseStatus))
	}
	if len(lines) > 0 {
		fmt.Fprintf(b, "\n%s:\n%s\n", label, strings.Join(lines, "\n"))
	}
}
