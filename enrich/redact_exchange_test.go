package enrich_test

import (
	"strings"
	"testing"

	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/reportx/evidence"
)

func TestRedactCredentialsCoversURLBodiesAndBaseline(t *testing.T) {
	ev := &evidence.HTTPEvidence{
		RequestURL:   "https://example.com/?auth=secret1&page=2",
		RequestBody:  []byte("password=secret2&name=bob"),
		ResponseBody: []byte(`{"idToken":"secret3","name":"bob"}`),
		Baseline: &evidence.HTTPEvidence{
			RequestURL:     "https://example.com/?access_token=secret4",
			RequestHeaders: map[string][]string{"Authorization": {"Bearer secret5"}},
		},
	}
	baseline := ev.Baseline

	enrich.RedactCredentials(ev)

	got := ev.RequestURL + string(ev.RequestBody) + string(ev.ResponseBody) + ev.Baseline.RequestURL + ev.Baseline.RequestHeaders["Authorization"][0]
	if strings.Contains(got, "secret") {
		t.Errorf("credential left in %q", got)
	}
	for _, want := range []string{"page=2", "name=bob", `"name":"bob"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%q removed from %q", want, got)
		}
	}
	if baseline.RequestHeaders["Authorization"][0] != "Bearer secret5" {
		t.Error("the caller's baseline was modified")
	}
}

func TestRedactCredentialsMasksSecretsEverywhere(t *testing.T) {
	ev := &evidence.HTTPEvidence{
		Summary:         "sent s3cr3t-value",
		RequestURL:      "https://example.com/?k=s3cr3t-value",
		RequestHeaders:  map[string][]string{"X-Custom": {"Key s3cr3t-value"}},
		ResponseBody:    []byte("echo s3cr3t-value"),
		ResponseHeaders: map[string][]string{"X-Echo": {"s3cr3t-value"}},
		Baseline:        &evidence.HTTPEvidence{RequestBody: []byte("v=s3cr3t-value")},
	}

	enrich.RedactCredentials(ev, enrich.WithSecrets("s3cr3t-value", "a"))

	got := ev.Summary + ev.RequestURL + ev.RequestHeaders["X-Custom"][0] + string(ev.ResponseBody) + ev.ResponseHeaders["X-Echo"][0] + string(ev.Baseline.RequestBody)
	if strings.Contains(got, "s3cr3t") {
		t.Errorf("secret left in %q", got)
	}
	if !strings.Contains(got, "example.com") {
		t.Errorf("short secret masked ordinary text: %q", got)
	}
}

func TestRedactCredentialsMasksOverlappingSecrets(t *testing.T) {
	ev := &evidence.HTTPEvidence{RequestURL: "https://example.com/?t=header.payload.signature"}

	enrich.RedactCredentials(ev, enrich.WithSecrets("header.payload.", "header.payload.signature"))

	if strings.Contains(ev.RequestURL, "signature") {
		t.Errorf("the end of the longest secret is left: %s", ev.RequestURL)
	}
}

func TestRedactCredentialsMasksCredentialNames(t *testing.T) {
	ev := &evidence.HTTPEvidence{
		RequestURL:   "https://example.com/?access-token=visible&page=2",
		RequestBody:  []byte("api-key=visible&page=2"),
		ResponseBody: []byte(`{"token": "visible", "tokens": "kept"}`),
	}

	enrich.RedactCredentials(ev)

	got := ev.RequestURL + string(ev.RequestBody) + string(ev.ResponseBody)
	if strings.Contains(got, "visible") || !strings.Contains(got, "kept") || strings.Count(got, "page=2") != 2 {
		t.Errorf("unexpected redaction: %s", got)
	}
}
