package api

import (
	"encoding/json"
	"errors"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

// runtimeRouter is mounted by registerControllerRoutes inside the existing
// controller authentication group. It introduces no listener or credential.
func runtimeRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(noStore)
	r.Post("/apply", postSavedRuntimeApply)
	return r
}

func postSavedRuntimeApply(w http.ResponseWriter, r *http.Request) {
	var fields map[string]json.RawMessage
	var request SavedRuntimeApplyRequest
	err := decodeRequestJSON(r, 1024, &fields)
	revision, exists := fields["expected_revision"]
	if len(r.URL.Query()) != 0 || err != nil || len(fields) != 1 || !exists || json.Unmarshal(revision, &request.ExpectedRevision) != nil || !validFullRevision(request.ExpectedRevision) {
		badRequest(w, r, "expected_revision must be the only field and contain a full lowercase saved SHA-256")
		return
	}
	if err := writerApply(r.Context(), request); err != nil {
		status, runtime := http.StatusServiceUnavailable, "not_applied"
		if errors.Is(err, ErrRuntimeIdentity) {
			status = http.StatusForbidden
		}
		render.Status(r, status)
		// This endpoint never saves and cannot attest a broker receipt. Its failure
		// token intentionally stays `not_applied` for companion compatibility; an
		// uncertain broker outcome is described only by the generic message and is
		// never retried. It never emits runtime_revision on failure.
		render.JSON(w, r, render.M{"save": "not_attempted", "runtime": runtime, "expected_revision": request.ExpectedRevision, "message": "saved runtime revision could not be confirmed applied"})
		return
	}
	render.JSON(w, r, render.M{"save": "not_attempted", "runtime": "applied", "runtime_revision": request.ExpectedRevision, "disk_revision": request.ExpectedRevision})
}
