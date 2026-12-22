package nodes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/5gpn/configwriter"
)

func preserveCLI(t *testing.T) {
	t.Helper()
	l, m, e, p, f := cliList, cliMutate, cliEUID, cliPreview, cliFallback
	t.Cleanup(func() { cliList = l; cliMutate = m; cliEUID = e; cliPreview = p; cliFallback = f })
}
func TestManagedCLIRootUsesBrokerWithoutStore(t *testing.T) {
	preserveCLI(t)
	cliEUID = func() int { return 0 }
	calls := 0
	cliList = func(context.Context) (configwriter.NodesView, error) {
		calls++
		return configwriter.NodesView{Revision: strings.Repeat("a", 64), Nodes: []configwriter.NodeView{{Config: "password: authorized-secret\n"}}}, nil
	}
	for _, args := range [][]string{{"list"}, {"list", "--config", "/etc/5gpn/mihomo/config.yaml"}} {
		var out bytes.Buffer
		if code := Run(args, strings.NewReader(""), &out); code != 0 || !strings.Contains(out.String(), "authorized-secret") {
			t.Fatalf("code=%d %s", code, out.String())
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}
func TestManagedCLIUnknownNeverRetriesOrFallsBack(t *testing.T) {
	preserveCLI(t)
	cliEUID = func() int { return 0 }
	calls := 0
	cliMutate = func(_ context.Context, revision string, op configwriter.Operation) (configwriter.Result, error) {
		calls++
		if revision != "baseline" || !strings.Contains(string(op.(configwriter.Import).Nodes), "private-key: /root/canary") {
			t.Fatal("wrong operation")
		}
		return configwriter.Result{Save: configwriter.CommitUnknown, RequestID: "request", BaselineRevision: strings.Repeat("a", 64), CandidateRevision: strings.Repeat("b", 64)}, errors.New("lost reply")
	}
	var out bytes.Buffer
	code := Run([]string{"import", "--revision", "baseline"}, strings.NewReader("name: full\ntype: http\nserver: test\nport: 80\nprivate-key: /root/canary\n"), &out)
	var v map[string]any
	decodeSingleJSON(t, out.Bytes(), &v)
	if code != 1 || calls != 1 || v["save"] != "commit_unknown" || v["runtime"] != "not_attempted" || v["candidate_revision"] != strings.Repeat("b", 64) {
		t.Fatalf("%d calls=%d %+v", code, calls, v)
	}
}
func TestRootExplicitLocalCLIRejectsBeforeConstructors(t *testing.T) {
	preserveCLI(t)
	cliEUID = func() int { return 0 }
	_, path, original := newTestStore(t, testConfig)
	for _, command := range []string{"list", "import", "delete"} {
		var out bytes.Buffer
		code := Run([]string{command, "--config", path}, strings.NewReader("password: do-not-log"), &out)
		var v errorOutput
		decodeSingleJSON(t, out.Bytes(), &v)
		if code != 1 || !strings.Contains(v.Error, "root local parsing is disabled") {
			t.Fatalf("%d %+v", code, v)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("file changed")
	}
}
func TestManagedCLISavedReceiptAndConflict(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(map[bool]string{false: "saved", true: "conflict"}[conflict], func(t *testing.T) {
			preserveCLI(t)
			cliMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
				if conflict {
					return configwriter.Result{Save: configwriter.NotSaved}, &configwriter.RevisionConflictError{Current: strings.Repeat("c", 64)}
				}
				return configwriter.Result{Save: configwriter.Saved, SavedRevision: strings.Repeat("b", 64)}, nil
			}
			cliList = func(context.Context) (configwriter.NodesView, error) {
				return configwriter.NodesView{Revision: strings.Repeat("b", 64), Nodes: []configwriter.NodeView{}}, nil
			}
			var out bytes.Buffer
			code := Run([]string{"delete", "--revision", "baseline", "--name", "full"}, strings.NewReader(""), &out)
			var v map[string]any
			if err := json.Unmarshal(out.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
			if conflict {
				if code != 1 || v["code"] != "revision_conflict" || v["revision"] != strings.Repeat("c", 64) {
					t.Fatalf("%d %+v", code, v)
				}
			} else if code != 0 || v["save"] != "saved" || v["runtime"] != "not_attempted" {
				t.Fatalf("%d %+v", code, v)
			}
		})
	}
}

func TestManagedCLIUpdateUsesTypedSameNameOperation(t *testing.T) {
	preserveCLI(t)
	cliEUID = func() int { return 0 }
	called := false
	cliMutate = func(_ context.Context, revision string, op configwriter.Operation) (configwriter.Result, error) {
		called = true
		if revision != strings.Repeat("a", 64) {
			t.Fatalf("revision=%q", revision)
		}
		u, ok := op.(configwriter.Update)
		if !ok || u.Name != "full" || !strings.Contains(string(u.Node), "password: authorized-secret") || !strings.Contains(string(u.Node), "opaque:") {
			t.Fatalf("operation=%#v", op)
		}
		return configwriter.Result{Save: configwriter.Saved, SavedRevision: strings.Repeat("b", 64)}, nil
	}
	cliList = func(context.Context) (configwriter.NodesView, error) {
		return configwriter.NodesView{Revision: strings.Repeat("b", 64), Nodes: []configwriter.NodeView{{Name: "full", Config: "password: authorized-secret\nopaque:\n  nested: retained\n"}}}, nil
	}
	var out bytes.Buffer
	code := Run([]string{"update", "--revision", strings.Repeat("a", 64), "--name", "full"}, strings.NewReader("name: full\ntype: http\npassword: authorized-secret\nopaque:\n  nested: retained\n"), &out)
	var result map[string]any
	decodeSingleJSON(t, out.Bytes(), &result)
	if code != 0 || !called || result["save"] != "saved" || result["updated"] != "full" || len(result["nodes"].([]any)) != 1 {
		t.Fatalf("code=%d result=%+v called=%v", code, result, called)
	}
}

func TestManagedCLIUpdateRejectsDifferentNameBeforeBroker(t *testing.T) {
	preserveCLI(t)
	cliEUID = func() int { return 0 }
	cliMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		t.Fatal("mismatched update reached broker")
		return configwriter.Result{}, nil
	}
	var out bytes.Buffer
	code := Run([]string{"update", "--revision", strings.Repeat("a", 64), "--name", "full"}, strings.NewReader("name: other\ntype: http\nserver: host\nport: 80\n"), &out)
	var response errorOutput
	decodeSingleJSON(t, out.Bytes(), &response)
	if code != 1 || response.Code != "invalid_input" {
		t.Fatalf("code=%d response=%+v", code, response)
	}
}

func TestManagedCLIFallbackGetAndSetUseBrokerAndShortRevision(t *testing.T) {
	preserveCLI(t)
	cliEUID = func() int { return 0 }
	short := strings.Repeat("a", 32)
	full := strings.Repeat("b", 64)
	cliFallback = func(context.Context) (configwriter.FallbackView, error) {
		return configwriter.FallbackView{Revision: full[:32], Group: "provider-leaf"}, nil
	}
	var getOut bytes.Buffer
	if code := Run([]string{"fallback", "get"}, strings.NewReader(""), &getOut); code != 0 || !strings.Contains(getOut.String(), "provider-leaf") {
		t.Fatalf("get failed: %d %s", code, getOut.String())
	}
	calls := 0
	cliMutate = func(_ context.Context, revision string, op configwriter.Operation) (configwriter.Result, error) {
		calls++
		set, ok := op.(configwriter.SetFallback)
		if !ok || revision != short || set.Group != "provider-leaf" {
			t.Fatalf("revision=%q operation=%#v", revision, op)
		}
		return configwriter.Result{Save: configwriter.Saved, SavedRevision: full}, nil
	}
	var setOut bytes.Buffer
	code := Run([]string{"fallback", "set", "--revision", short, "--group", "provider-leaf"}, strings.NewReader(""), &setOut)
	var result map[string]any
	decodeSingleJSON(t, setOut.Bytes(), &result)
	if code != 0 || calls != 1 || result["save"] != "saved" || result["runtime"] != "not_attempted" || result["revision"] != full[:32] || result["group"] != "provider-leaf" {
		t.Fatalf("code=%d calls=%d result=%+v", code, calls, result)
	}
}

func TestManagedCLIFallbackUnknownDoesNotReadOrRetry(t *testing.T) {
	preserveCLI(t)
	cliEUID = func() int { return 0 }
	reads := 0
	cliFallback = func(context.Context) (configwriter.FallbackView, error) {
		reads++
		t.Fatal("fallback projection read after uncertain save")
		return configwriter.FallbackView{}, nil
	}
	cliMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		return configwriter.Result{Save: configwriter.CommitUnknown, BaselineRevision: strings.Repeat("a", 64), CandidateRevision: strings.Repeat("b", 64)}, errors.New("lost reply")
	}
	var out bytes.Buffer
	code := Run([]string{"fallback-set", "--revision", strings.Repeat("a", 32), "--group", "leaf"}, strings.NewReader(""), &out)
	var result map[string]any
	decodeSingleJSON(t, out.Bytes(), &result)
	if code != 1 || reads != 0 || result["save"] != "commit_unknown" || result["runtime"] != "not_attempted" {
		t.Fatalf("code=%d reads=%d result=%+v", code, reads, result)
	}
}

func TestManagedCLIPreviewNeverMutatesAndPreservesFullCandidate(t *testing.T) {
	preserveCLI(t)
	cliPreview = func(_ context.Context, revision string, raw []byte) (configwriter.ImportPreview, error) {
		if revision != strings.Repeat("a", 64) || !strings.Contains(string(raw), "authorized-secret") {
			t.Fatal("wrong preview input")
		}
		return configwriter.ImportPreview{Revision: revision, CandidateRevision: strings.Repeat("b", 64), Added: []string{"full"}, Nodes: []configwriter.NodeView{{Config: "password: authorized-secret"}}}, nil
	}
	cliMutate = func(context.Context, string, configwriter.Operation) (configwriter.Result, error) {
		t.Fatal("preview mutated")
		return configwriter.Result{}, nil
	}
	var out bytes.Buffer
	code := Run([]string{"import", "--dry-run", "--revision", strings.Repeat("a", 64)}, strings.NewReader("name: full\ntype: http\npassword: authorized-secret\n"), &out)
	if code != 0 || !strings.Contains(out.String(), "authorized-secret") {
		t.Fatalf("%d %s", code, out.String())
	}
}
