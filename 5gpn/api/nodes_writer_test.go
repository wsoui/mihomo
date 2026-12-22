package api

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/5gpn/configwriter"
	C "github.com/metacubex/mihomo/constant"
)

func nodeRequest(revision, content string) string {
	v, _ := json.Marshal(nodesImportRequest{revision, content})
	return string(v)
}

const secretNode = "name: full\ntype: http\nserver: localhost\nport: 8080\npassword: visible-secret\nprivate-key: /root/must-never-open\nopaque:\n  nested: retained\n"

func TestNodesReadPreservesAuthorizedFullConfig(t *testing.T) {
	preserveWriterSeams(t)
	writerList = func(context.Context) (configwriter.NodesView, error) {
		return configwriter.NodesView{Revision: strings.Repeat("a", 64), Group: "Proxies", Nodes: []configwriter.NodeView{{Name: "full", Type: "http", Config: secretNode}}}, nil
	}
	code, v := requestJSON(t, nodesRouter(), http.MethodGet, "/", "")
	nodes := v["nodes"].([]any)
	if code != 200 || v["revision"] != strings.Repeat("a", 64) || nodes[0].(map[string]any)["config"] != secretNode {
		t.Fatalf("%d %+v", code, v)
	}
}
func TestNodeMutationsUseTypedBrokerThenExactProjectionThenApply(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			preserveWriterSeams(t)
			order := ""
			writerMutate = func(_ context.Context, revision string, op configwriter.Operation) (configwriter.Result, error) {
				order += "M"
				if revision != strings.Repeat("a", 64) {
					t.Fatal(revision)
				}
				switch method {
				case http.MethodPost:
					if !strings.Contains(string(op.(configwriter.Import).Nodes), "visible-secret") {
						t.Fatal("secret stripped")
					}
				case http.MethodPut:
					if !strings.Contains(string(op.(configwriter.Update).Node), "nested: retained") {
						t.Fatal("opaque field stripped")
					}
				case http.MethodDelete:
					if op.(configwriter.Delete).Name != "full" {
						t.Fatal(op)
					}
				}
				return savedResult(), nil
			}
			writerList = func(context.Context) (configwriter.NodesView, error) {
				order += "L"
				return configwriter.NodesView{Revision: savedResult().SavedRevision, Nodes: []configwriter.NodeView{{Name: "full", Config: secretNode}}}, nil
			}
			writerApply = func(_ context.Context, request SavedRuntimeApplyRequest) error {
				order += "A"
				if request.ExpectedRevision != savedResult().SavedRevision {
					t.Fatal(request.ExpectedRevision)
				}
				return nil
			}
			path := "/full"
			if method == http.MethodPost {
				path = "/import"
			}
			code, v := requestJSON(t, nodesRouter(), method, path, nodeRequest(strings.Repeat("a", 64), secretNode))
			if code != 200 || order != "MLA" || v["revision"] != savedResult().SavedRevision || v["runtime"] != "applied" || len(v["nodes"].([]any)) != 1 {
				t.Fatalf("%d %+v order=%s", code, v, order)
			}
		})
	}
}
func TestNodesNeverReadOrApplyAfterUnknownOrNotSaved(t *testing.T) {
	for _, state := range []configwriter.SaveState{configwriter.NotSaved, configwriter.CommitUnknown} {
		t.Run(string(state), func(t *testing.T) {
			preserveWriterSeams(t)
			writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
				v := savedResult()
				v.Save = state
				v.SavedRevision = ""
				return v, errors.New("failure")
			}
			writerList = func(context.Context) (configwriter.NodesView, error) {
				t.Fatal("read after uncertain mutation")
				return configwriter.NodesView{}, nil
			}
			writerApply = func(context.Context, SavedRuntimeApplyRequest) error {
				t.Fatal("apply after uncertain mutation")
				return nil
			}
			code, v := requestJSON(t, nodesRouter(), http.MethodPost, "/import", nodeRequest(strings.Repeat("a", 64), secretNode))
			if code != 503 || v["save"] != string(state) || v["runtime"] != "not_attempted" {
				t.Fatalf("%d %+v", code, v)
			}
		})
	}
}
func TestNodesSavedReadFailureOrNewerRevisionNeverApplies(t *testing.T) {
	for _, unavailable := range []bool{true, false} {
		t.Run(map[bool]string{true: "read failure", false: "newer revision"}[unavailable], func(t *testing.T) {
			preserveWriterSeams(t)
			writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
				return savedResult(), nil
			}
			writerList = func(context.Context) (configwriter.NodesView, error) {
				if unavailable {
					return configwriter.NodesView{}, errors.New("unavailable")
				}
				return configwriter.NodesView{Revision: strings.Repeat("c", 64)}, nil
			}
			writerApply = func(context.Context, SavedRuntimeApplyRequest) error {
				t.Fatal("apply of wrong projection")
				return nil
			}
			code, v := requestJSON(t, nodesRouter(), http.MethodPost, "/import", nodeRequest(strings.Repeat("a", 64), secretNode))
			if code != 503 || v["save"] != "saved" || v["saved_revision"] != savedResult().SavedRevision || v["runtime"] != "not_attempted" {
				t.Fatalf("%d %+v", code, v)
			}
		})
	}
}
func TestNodesApplyFailureKeepsSavedReceiptAndFullConfig(t *testing.T) {
	preserveWriterSeams(t)
	writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		return savedResult(), nil
	}
	writerList = func(context.Context) (configwriter.NodesView, error) {
		return configwriter.NodesView{Revision: savedResult().SavedRevision, Nodes: []configwriter.NodeView{{Config: secretNode}}}, nil
	}
	writerApply = func(context.Context, SavedRuntimeApplyRequest) error { return errors.New("private runtime error") }
	code, v := requestJSON(t, nodesRouter(), http.MethodPost, "/import", nodeRequest(strings.Repeat("a", 64), secretNode))
	if code != 500 || v["save"] != "saved" || v["runtime"] != "reload_failed" || v["nodes"].([]any)[0].(map[string]any)["config"] != secretNode {
		t.Fatalf("%d %+v", code, v)
	}
}
func TestPreviewExplicitlyUnavailableWhenBrokerRejects(t *testing.T) {
	preserveWriterSeams(t)
	writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		t.Fatal("preview mutated")
		return configwriter.Result{}, nil
	}
	writerPreview = func(context.Context, string, []byte) (configwriter.ImportPreview, error) {
		return configwriter.ImportPreview{}, errors.New("validator unavailable")
	}
	code, v := requestJSON(t, nodesRouter(), http.MethodPost, "/preview", nodeRequest(strings.Repeat("a", 64), secretNode))
	if code != 503 || !strings.Contains(v["message"].(string), "broker") {
		t.Fatalf("%d %+v", code, v)
	}
}
func TestBrokerFailureHasNoDirectFileFallback(t *testing.T) {
	preserveWriterSeams(t)
	old := C.Path.Config()
	t.Cleanup(func() { C.SetConfig(old) })
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := []byte("must remain untouched\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	C.SetConfig(path)
	writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		return configwriter.Result{Save: configwriter.NotSaved}, errors.New("broker offline")
	}
	code, _ := requestJSON(t, nodesRouter(), http.MethodPost, "/import", nodeRequest(strings.Repeat("a", 64), secretNode))
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(raw) || code != 503 {
		t.Fatalf("code=%d raw=%s err=%v", code, after, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("unexpected direct persistence artifacts: %v", entries)
	}
}
func TestRootRuntimeApplyFailsBeforeOpeningOrParsing(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root boundary case")
	}
	old := C.Path.Config()
	t.Cleanup(func() { C.SetConfig(old) })
	C.SetConfig("/root/this-runtime-canary-must-not-be-opened")
	err := applySavedConfig(context.Background(), strings.Repeat("a", 64))
	if err == nil || !strings.Contains(err.Error(), "non-root") {
		t.Fatalf("%v", err)
	}
}

func TestPreviewUsesBrokerAndRetainsCompleteCandidateView(t *testing.T) {
	preserveWriterSeams(t)
	writerPreview = func(_ context.Context, revision string, raw []byte) (configwriter.ImportPreview, error) {
		if revision != strings.Repeat("a", 64) || !strings.Contains(string(raw), "visible-secret") {
			t.Fatal("wrong normalized input")
		}
		return configwriter.ImportPreview{Revision: revision, CandidateRevision: strings.Repeat("b", 64), Added: []string{"full"}, Nodes: []configwriter.NodeView{{Name: "full", Config: secretNode}}}, nil
	}
	writerMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		t.Fatal("preview mutated")
		return configwriter.Result{}, nil
	}
	writerApply = func(context.Context, SavedRuntimeApplyRequest) error { t.Fatal("preview applied"); return nil }
	code, v := requestJSON(t, nodesRouter(), http.MethodPost, "/preview", nodeRequest(strings.Repeat("a", 64), secretNode))
	if code != 200 || v["candidate_revision"] != strings.Repeat("b", 64) || v["nodes"].([]any)[0].(map[string]any)["config"] != secretNode {
		t.Fatalf("%d %+v", code, v)
	}
}

func TestAPIProductionSourcesHaveNoDirectPersistenceOrLegacyParserPath(t *testing.T) {
	for _, path := range []string{"nodes.go", "fallback.go"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"nodes.New(", "os.WriteFile(", "os.Rename(", "os.CreateTemp(", "ParseWithPath(", "ParseWithBytes(", "setFallbackGroup(", "persistConfigFile("} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("%s reaches forbidden legacy path %s", path, forbidden)
			}
		}
	}
}
