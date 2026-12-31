package format

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/evidence"
)

type SARIFFormatter struct{}

func NewSARIFFormatter() *SARIFFormatter { return &SARIFFormatter{} }

type sarifRoot struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level          string              `json:"level"`
	Message        sarifMessage        `json:"message"`
	AssociatedRule *sarifRuleReference `json:"associatedRule,omitempty"`
	Locations      []sarifLocation     `json:"locations,omitempty"`
}

type sarifRuleReference struct {
	ID string `json:"id"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifMessage   `json:"shortDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Rank                float64           `json:"rank,omitempty"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	WebRequest          *sarifWebRequest  `json:"webRequest,omitempty"`
	WebResponse         *sarifWebResponse `json:"webResponse,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifWebRequest struct {
	Method  string            `json:"method,omitempty"`
	Target  string            `json:"target,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    *sarifMessage     `json:"body,omitempty"`
}

type sarifWebResponse struct {
	StatusCode int               `json:"statusCode,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       *sarifMessage     `json:"body,omitempty"`
}

type sarifExchange struct {
	Request  *sarifWebRequest  `json:"webRequest,omitempty"`
	Response *sarifWebResponse `json:"webResponse,omitempty"`
}

func toSARIFExchange(ev *evidence.HTTPEvidence) sarifExchange {
	headers := func(h map[string][]string) map[string]string {
		if len(h) == 0 {
			return nil
		}
		joined := make(map[string]string, len(h))
		for name, values := range h {
			joined[name] = strings.Join(values, ", ")
		}
		return joined
	}
	body := func(b []byte) *sarifMessage {
		if len(b) == 0 {
			return nil
		}
		return &sarifMessage{Text: string(b)}
	}
	var out sarifExchange
	if ev.RequestMethod != "" || ev.RequestURL != "" {
		out.Request = &sarifWebRequest{Method: ev.RequestMethod, Target: ev.RequestURL, Headers: headers(ev.RequestHeaders), Body: body(ev.RequestBody)}
	}
	if ev.ResponseStatus != 0 {
		out.Response = &sarifWebResponse{StatusCode: ev.ResponseStatus, Headers: headers(ev.ResponseHeaders), Body: body(ev.ResponseBody)}
	}
	return out
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func sarifLevel(s reportx.Severity) string {
	switch s {
	case reportx.SeverityCritical, reportx.SeverityHigh:
		return "error"
	case reportx.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// sarifRank maps confidence to a SARIF result rank (0-100, higher is more
// certain); 0 means unspecified and is omitted.
func sarifRank(c reportx.Confidence) float64 {
	switch c {
	case reportx.ConfidenceConfirmed:
		return 100
	case reportx.ConfidenceFirm:
		return 70
	case reportx.ConfidenceTentative:
		return 30
	default:
		return 0
	}
}

func (f *SARIFFormatter) Format(r *reportx.Report) ([]byte, error) {
	ruleMap := make(map[string]sarifRule)
	ruleOrder := []string{}
	for _, finding := range r.Findings {
		ruleID := finding.CWEID
		if ruleID == "" {
			ruleID = "UNKNOWN"
		}
		if _, exists := ruleMap[ruleID]; !exists {
			name := finding.CWEName
			if name == "" {
				name = ruleID
			}
			props := map[string]any{
				"tags": []string{"security"},
			}
			if finding.OwaspTop10 != "" {
				props["tags"] = []string{"security", finding.OwaspTop10}
			}
			if finding.CVSS40Score > 0 {
				props["security-severity"] = fmt.Sprintf("%.1f", finding.CVSS40Score)
			} else if finding.CVSS31Score > 0 {
				props["security-severity"] = fmt.Sprintf("%.1f", finding.CVSS31Score)
			}
			ruleMap[ruleID] = sarifRule{
				ID:               ruleID,
				Name:             name,
				ShortDescription: sarifMessage{Text: name},
				Properties:       props,
			}
			ruleOrder = append(ruleOrder, ruleID)
		}
		if rule := ruleMap[ruleID]; rule.HelpURI == "" && len(finding.References) > 0 {
			rule.HelpURI = finding.References[0]
			ruleMap[ruleID] = rule
		}
	}
	sort.Strings(ruleOrder)
	rules := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, ruleMap[id])
	}

	results := make([]sarifResult, 0, len(r.Findings))
	for _, finding := range r.Findings {
		ruleID := finding.CWEID
		if ruleID == "" {
			ruleID = "UNKNOWN"
		}
		result := sarifResult{
			RuleID:  ruleID,
			Level:   sarifLevel(finding.Severity),
			Message: sarifMessage{Text: finding.Description},
		}
		if finding.URL != "" {
			result.Locations = []sarifLocation{
				{PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: finding.URL},
				}},
			}
		}
		if finding.FingerprintHash != "" {
			result.PartialFingerprints = map[string]string{
				"primaryLocationLineHash": finding.FingerprintHash,
			}
		}
		props := map[string]any{}
		if finding.Confidence != "" {
			result.Rank = sarifRank(finding.Confidence)
			props["confidence"] = string(finding.Confidence)
		}
		if finding.CVSS40Score > 0 {
			props["security-severity"] = fmt.Sprintf("%.1f", finding.CVSS40Score)
		} else if finding.CVSS31Score > 0 {
			props["security-severity"] = fmt.Sprintf("%.1f", finding.CVSS31Score)
		}
		if ev, ok := finding.Evidence.(*evidence.HTTPEvidence); ok && ev != nil {
			exchange := toSARIFExchange(ev)
			result.WebRequest, result.WebResponse = exchange.Request, exchange.Response
			if ev.Baseline != nil {
				props["baseline"] = toSARIFExchange(ev.Baseline)
			}
		}
		if len(props) > 0 {
			result.Properties = props
		}
		results = append(results, result)
	}

	runProps := map[string]any{
		"generated_by": reportx.Watermark,
	}
	if !r.Coverage.IsZero() {
		runProps["coverage"] = map[string]int{
			"run":     r.Coverage.Run,
			"skipped": r.Coverage.Skipped,
			"errored": r.Coverage.Errored,
		}
	}
	var invocations []sarifInvocation
	if len(r.Errors) > 0 || !r.Coverage.IsZero() {
		inv := sarifInvocation{ExecutionSuccessful: len(r.Errors) == 0 && r.Coverage.Errored == 0}
		for _, e := range r.Errors {
			n := sarifNotification{Level: "error", Message: sarifMessage{Text: e.Message}}
			if e.CheckID != "" {
				n.AssociatedRule = &sarifRuleReference{ID: e.CheckID}
			}
			if e.Resource != "" {
				n.Locations = []sarifLocation{
					{PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: e.Resource},
					}},
				}
			}
			inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, n)
		}
		invocations = []sarifInvocation{inv}
	}

	root := sarifRoot{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           r.ToolName,
						Version:        r.ToolVersion,
						InformationURI: "https://github.com/cerberauth/reportx",
						Rules:          rules,
					},
				},
				Invocations: invocations,
				Results:     results,
				Properties:  runProps,
			},
		},
	}
	return json.MarshalIndent(root, "", "  ")
}

func (f *SARIFFormatter) MediaType() string     { return "application/sarif+json" }
func (f *SARIFFormatter) FileExtension() string { return ".sarif.json" }
