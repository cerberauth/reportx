package format_test

import (
	"strings"
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/evidence"
	"github.com/cerberauth/reportx/format"
)

func baselineReport() *reportx.Report {
	return &reportx.Report{
		ToolName: "scanner",
		Target:   "https://api.example.com",
		Findings: []reportx.Finding{{
			ID:         "bypass",
			Title:      "Bypass",
			Severity:   reportx.SeverityHigh,
			Confidence: reportx.ConfidenceFirm,
			Status:     reportx.StatusActive,
			URL:        "https://api.example.com/admin",
			Evidence: &evidence.HTTPEvidence{
				Summary:        "the anonymous request got the answer",
				RequestMethod:  "GET",
				RequestURL:     "https://api.example.com/admin?as=anonymous",
				RequestHeaders: map[string][]string{"X-Probe": {"decisive"}},
				ResponseStatus: 200,
				Baseline: &evidence.HTTPEvidence{
					RequestMethod:  "GET",
					RequestURL:     "https://api.example.com/admin?as=owner",
					ResponseStatus: 200,
				},
			},
		}},
	}
}

func TestFormatsShowTheDecisiveAndBaselineExchanges(t *testing.T) {
	for _, name := range format.FormatNames {
		t.Run(string(name), func(t *testing.T) {
			formatter, err := format.NewFormatter(string(name))
			if err != nil {
				t.Fatal(err)
			}
			out, err := formatter.Format(baselineReport())
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"as=anonymous", "as=owner", "firm"} {
				if !strings.Contains(strings.ToLower(string(out)), want) {
					t.Errorf("%s output misses %q:\n%s", name, want, out)
				}
			}
		})
	}
}
