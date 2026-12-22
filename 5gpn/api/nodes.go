package api

import (
	"encoding/json"
	"strings"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/5gpn/configwriter"
	"github.com/metacubex/mihomo/5gpn/nodeinput"
)

func nodesRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(noStore)
	r.Get("/", getNodes)
	r.Post("/preview", previewNodes)
	r.Post("/import", importNodes)
	r.Put("/{name}", updateNode)
	r.Delete("/{name}", deleteNode)
	return r
}

type nodesImportRequest struct {
	Revision string `json:"revision"`
	Content  string `json:"content"`
}
type nodesDeleteRequest struct {
	Revision string `json:"revision"`
}

func getNodes(w http.ResponseWriter, r *http.Request) {
	v, err := writerList(r.Context())
	if err != nil {
		writerFailure(w, r, err)
		return
	}
	render.JSON(w, r, v)
}
func previewNodes(w http.ResponseWriter, r *http.Request) {
	var body nodesImportRequest
	if !decodeNodesImport(w, r, &body) {
		return
	}
	raw, _, err := nodeinput.Normalize([]byte(body.Content), false)
	if err != nil {
		badRequest(w, r, "invalid node input")
		return
	}
	preview, err := writerPreview(r.Context(), body.Revision, raw)
	if err != nil {
		writerFailure(w, r, err)
		return
	}
	render.JSON(w, r, preview)
}
func importNodes(w http.ResponseWriter, r *http.Request) {
	var body nodesImportRequest
	if !decodeNodesImport(w, r, &body) {
		return
	}
	raw, names, err := nodeinput.Normalize([]byte(body.Content), false)
	if err != nil {
		badRequest(w, r, "invalid node input")
		return
	}
	result, err := writerMutate(r.Context(), body.Revision, configwriter.Import{Nodes: raw})
	finishNodeMutation(w, r, result, err, render.M{"added": names})
}
func updateNode(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if strings.TrimSpace(name) == "" {
		badRequest(w, r, "node name is required")
		return
	}
	var body nodesImportRequest
	if !decodeNodesImport(w, r, &body) {
		return
	}
	raw, names, err := nodeinput.Normalize([]byte(body.Content), true)
	if err != nil || names[0] != name {
		badRequest(w, r, "exactly one same-name node is required")
		return
	}
	result, err := writerMutate(r.Context(), body.Revision, configwriter.Update{Name: name, Node: raw})
	finishNodeMutation(w, r, result, err, render.M{"updated": name})
}
func deleteNode(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if strings.TrimSpace(name) == "" {
		badRequest(w, r, "node name is required")
		return
	}
	var body nodesDeleteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		badRequest(w, r, "malformed request body")
		return
	}
	if body.Revision == "" {
		badRequest(w, r, "revision is required")
		return
	}
	result, err := writerMutate(r.Context(), body.Revision, configwriter.Delete{Name: name})
	finishNodeMutation(w, r, result, err, render.M{"removed": name})
}
func finishNodeMutation(w http.ResponseWriter, r *http.Request, result configwriter.Result, err error, payload render.M) {
	if result.Save == configwriter.Saved && err == nil {
		view, readErr := writerList(r.Context())
		if readErr != nil || view.Revision != result.SavedRevision {
			for k, v := range mutationState(result) {
				payload[k] = v
			}
			payload["revision"] = result.SavedRevision
			payload["message"] = "configuration saved; exact saved node projection unavailable; runtime not attempted"
			render.Status(r, http.StatusServiceUnavailable)
			render.JSON(w, r, payload)
			return
		}
		payload["nodes"] = view.Nodes
	}
	finishMutation(w, r, result, err, payload)
}
func decodeNodesImport(w http.ResponseWriter, r *http.Request, body *nodesImportRequest) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, nodeinput.MaxImportBytes+(64<<10))).Decode(body); err != nil {
		badRequest(w, r, "malformed request body")
		return false
	}
	if body.Revision == "" {
		badRequest(w, r, "revision is required; read the node list first and quote what it returned")
		return false
	}
	if strings.TrimSpace(body.Content) == "" || len(body.Content) > nodeinput.MaxImportBytes {
		badRequest(w, r, "content is empty or exceeds the 1 MiB import limit")
		return false
	}
	return true
}
