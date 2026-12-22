package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/5gpn/configwriter"
)

func preserveWriterSeams(t *testing.T) {
	t.Helper()
	m, l, f, a, g, p := writerMutate, writerList, writerFallback, writerApply, isFallbackGroupAvailable, writerPreview
	t.Cleanup(func() {
		writerMutate = m
		writerList = l
		writerFallback = f
		writerApply = a
		isFallbackGroupAvailable = g
		writerPreview = p
	})
}
func requestJSON(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	h.ServeHTTP(w, r)
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("JSON %s: %v", w.Body.String(), err)
	}
	return w.Code, v
}
func savedResult() configwriter.Result {
	return configwriter.Result{RequestID: "test-request", Save: configwriter.Saved, Runtime: configwriter.RuntimeNotAttempted, BaselineRevision: strings.Repeat("a", 64), CandidateRevision: strings.Repeat("b", 64), SavedRevision: strings.Repeat("b", 64)}
}
func TestFallbackReadsThroughBroker(t *testing.T) {
	preserveWriterSeams(t)
	calls := 0
	writerFallback = func(context.Context) (configwriter.FallbackView, error) {
		calls++
		return configwriter.FallbackView{Revision: strings.Repeat("a", 32), Group: "日本家宽"}, nil
	}
	code, v := requestJSON(t, fallbackRouter(), http.MethodGet, "/", "")
	if code != 200 || v["group"] != "日本家宽" || len(v["revision"].(string)) != 32 || calls != 1 {
		t.Fatalf("%d %+v calls=%d", code, v, calls)
	}
}
func TestFallbackSendsProviderLeafUnchangedAndSeparatesApply(t *testing.T) {
	preserveWriterSeams(t)
	isFallbackGroupAvailable = func(s string) bool { return s == "provider-only" }
	mutations, applies := 0, 0
	writerMutate = func(_ context.Context, revision string, op configwriter.Operation) (configwriter.Result, error) {
		mutations++
		if revision != strings.Repeat("a", 32) || op.(configwriter.SetFallback).Group != "provider-only" {
			t.Fatalf("%s %#v", revision, op)
		}
		return savedResult(), nil
	}
	writerApply = func(_ context.Context, request SavedRuntimeApplyRequest) error {
		applies++
		if mutations != 1 || request.ExpectedRevision != savedResult().SavedRevision {
			t.Fatal("wrong apply order or digest")
		}
		return nil
	}
	code, v := requestJSON(t, fallbackRouter(), http.MethodPut, "/", `{"revision":"`+strings.Repeat("a", 32)+`","group":"provider-only"}`)
	if code != 200 || v["save"] != "saved" || v["runtime"] != "applied" || v["revision"] != strings.Repeat("b", 32) || v["saved_revision"] != strings.Repeat("b", 64) || applies != 1 {
		t.Fatalf("%d %+v applies=%d", code, v, applies)
	}
}
func TestFallbackNoApplyAfterRejectedOrUnknown(t *testing.T) {
	for _, state := range []configwriter.SaveState{configwriter.NotSaved, configwriter.CommitUnknown} {
		t.Run(string(state), func(t *testing.T) {
			preserveWriterSeams(t)
			isFallbackGroupAvailable = func(string) bool { return true }
			calls := 0
			writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
				calls++
				r := savedResult()
				r.Save = state
				r.SavedRevision = ""
				return r, errors.New("secret broker detail")
			}
			writerApply = func(context.Context, SavedRuntimeApplyRequest) error { t.Fatal("unsafe apply"); return nil }
			code, v := requestJSON(t, fallbackRouter(), http.MethodPut, "/", `{"revision":"a","group":"leaf"}`)
			if code != 503 || v["save"] != string(state) || v["runtime"] != "not_attempted" || v["candidate_revision"] != strings.Repeat("b", 64) || calls != 1 {
				t.Fatalf("%d %+v calls=%d", code, v, calls)
			}
		})
	}
}
func TestFallbackConflictPreservesShortRevision(t *testing.T) {
	preserveWriterSeams(t)
	isFallbackGroupAvailable = func(string) bool { return true }
	writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		return configwriter.Result{Save: configwriter.NotSaved}, &configwriter.RevisionConflictError{Current: strings.Repeat("c", 32)}
	}
	code, v := requestJSON(t, fallbackRouter(), http.MethodPut, "/", `{"revision":"a","group":"leaf"}`)
	if code != 409 || v["revision"] != strings.Repeat("c", 32) {
		t.Fatalf("%d %+v", code, v)
	}
}
func TestFallbackUnavailableLeafRejectedBeforeBroker(t *testing.T) {
	preserveWriterSeams(t)
	isFallbackGroupAvailable = func(string) bool { return false }
	writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		t.Fatal("unavailable leaf reached broker")
		return configwriter.Result{}, nil
	}
	for _, name := range []string{"DIRECT", "REJECT", "GLOBAL", "selector"} {
		code, _ := requestJSON(t, fallbackRouter(), http.MethodPut, "/", `{"revision":"a","group":"`+name+`"}`)
		if code != 400 {
			t.Fatalf("%s: %d", name, code)
		}
	}
}

// Terminal MATCH transformation belongs to the shared inert writer, not the
// HTTP service. Keep the historical guard/suffix regression at this boundary.
func TestFallbackSharedPlannerRetainsGuardsAndMatchSuffix(t *testing.T) {
	raw := []byte("proxies:\n  - {name: leaf, type: http, server: host, port: 80}\nproxy-groups:\n  - {name: Proxies, type: select, proxies: [leaf]}\nrules:\n  - DOMAIN,console.example,DIRECT\n  - MATCH,leaf\n  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve\n  - MATCH,leaf,no-resolve\n")
	_, revision := configwriter.Revisions(raw)
	p, err := configwriter.Prepare(raw, revision, configwriter.SetFallback{Group: "leaf"})
	if err != nil {
		t.Fatal(err)
	}
	for _, guard := range []string{"DOMAIN,console.example,DIRECT", "MATCH,leaf,no-resolve", "IP-CIDR,10.0.0.0/8,REJECT,no-resolve"} {
		if !strings.Contains(string(p.Candidate()), guard) {
			t.Fatalf("lost %s: %s", guard, p.Candidate())
		}
	}
	for _, invalid := range []string{"DIRECT", "REJECT", "GLOBAL", "Proxies"} {
		if _, err := configwriter.Prepare(raw, revision, configwriter.SetFallback{Group: invalid}); err == nil {
			t.Fatalf("accepted non-leaf %q", invalid)
		}
	}
}
