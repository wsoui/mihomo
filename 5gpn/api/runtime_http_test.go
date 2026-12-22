package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
)

// These handler tests use an apply double; controller authentication is tested
// separately at the real external-router group in hub/route.
func TestSavedRuntimeEndpointStrictRequest(t *testing.T) {
	revision := strings.Repeat("a", 64)
	good := `{"expected_revision":"` + revision + `"}`
	tests := []struct{ name, path, body string }{
		{"path", "/apply", `{"expected_revision":"` + revision + `","path":"/tmp/canary"}`},
		{"content", "/apply", `{"expected_revision":"` + revision + `","content":"secret"}`},
		{"unknown", "/apply", `{"expected_revision":"` + revision + `","unknown":true}`},
		{"duplicate", "/apply", `{"expected_revision":"` + revision + `","expected_revision":"` + revision + `"}`},
		{"case alias", "/apply", `{"Expected_Revision":"` + revision + `"}`},
		{"trailing", "/apply", good + `{}`},
		{"oversized", "/apply", strings.Repeat(" ", 1025) + good},
		{"missing", "/apply", `{}`}, {"null", "/apply", `null`},
		{"wrong type", "/apply", `{"expected_revision":3}`},
		{"short", "/apply", `{"expected_revision":"abcd"}`},
		{"uppercase", "/apply", `{"expected_revision":"` + strings.Repeat("A", 64) + `"}`},
		{"invalid utf8", "/apply", `{"expected_revision":"` + string([]byte{0xff}) + `"}`},
		{"query path", "/apply?path=/tmp/canary", good},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			preserveWriterSeams(t)
			writerApply = func(context.Context, SavedRuntimeApplyRequest) error {
				t.Fatal("invalid request reached apply")
				return nil
			}
			code, _ := requestJSON(t, runtimeRouter(), http.MethodPost, tc.path, tc.body)
			if code != http.StatusBadRequest {
				t.Fatalf("status=%d", code)
			}
		})
	}
}

func TestSavedRuntimeEndpointResponseContract(t *testing.T) {
	revision := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name    string
		err     error
		code    int
		runtime string
	}{
		{"success", nil, 200, "applied"},
		{"identity", ErrRuntimeIdentity, 403, "not_applied"},
		{"pre apply failure", errors.New("private secret canary"), 503, "not_applied"},
		{"uncertain apply", errors.Join(ErrRuntimeUncertain, errors.New("private secret canary")), 503, "apply_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			preserveWriterSeams(t)
			calls := 0
			writerApply = func(_ context.Context, request SavedRuntimeApplyRequest) error {
				calls++
				if request.ExpectedRevision != revision {
					t.Fatal(request)
				}
				return tc.err
			}
			router := chi.NewRouter()
			registerControllerRoutes(router)
			code, v := requestJSON(t, router, http.MethodPost, "/5gpn/runtime/apply", `{"expected_revision":"`+revision+`"}`)
			if code != tc.code || v["runtime"] != tc.runtime || v["save"] != "not_attempted" || calls != 1 {
				t.Fatalf("%d %+v calls=%d", code, v, calls)
			}
			if tc.err == nil {
				if v["runtime_revision"] != revision || v["disk_revision"] != revision {
					t.Fatal(v)
				}
			} else {
				if _, ok := v["runtime_revision"]; ok {
					t.Fatal("failure claimed runtime revision")
				}
				if _, ok := v["disk_revision"]; ok {
					t.Fatal("failure claimed disk equality")
				}
			}
			for _, value := range v {
				if text, ok := value.(string); ok && strings.Contains(text, "canary") {
					t.Fatal("leaked apply error")
				}
			}
		})
	}
}
