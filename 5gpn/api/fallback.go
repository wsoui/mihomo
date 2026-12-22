package api

import (
	"encoding/json"
	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/5gpn/configwriter"
	"github.com/metacubex/mihomo/tunnel"
	"strings"
)

func fallbackRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(noStore)
	r.Get("/", getFallback)
	r.Put("/", putFallback)
	return r
}

var isFallbackGroupAvailable = tunnel.IsClientRouteProxy

type fallbackWriteRequest struct {
	Revision string `json:"revision"`
	Group    string `json:"group"`
}

func getFallback(w http.ResponseWriter, r *http.Request) {
	v, err := writerFallback(r.Context())
	if err != nil {
		writerFailure(w, r, err)
		return
	}
	render.JSON(w, r, v)
}
func putFallback(w http.ResponseWriter, r *http.Request) {
	var body fallbackWriteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		badRequest(w, r, "malformed request body")
		return
	}
	body.Group = strings.TrimSpace(body.Group)
	if body.Revision == "" || body.Group == "" {
		badRequest(w, r, "revision and group are required")
		return
	}
	if !isFallbackGroupAvailable(body.Group) {
		badRequest(w, r, "group is not an available real proxy")
		return
	}
	// Live availability includes provider leaves; never narrow it to a static
	// allowlist here. Broker independent provider evidence is still a release gate.
	result, err := writerMutate(r.Context(), body.Revision, configwriter.SetFallback{Group: body.Group})
	finishMutation(w, r, result, err, render.M{"group": body.Group})
}
