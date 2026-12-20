package api

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/5gpn/nodes"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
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

func currentNodeStore() (*nodes.Store, error) {
	return nodes.New(C.Path.Config())
}

func getNodes(w http.ResponseWriter, r *http.Request) {
	store, err := currentNodeStore()
	if err != nil {
		nodesError(w, r, err)
		return
	}
	view, err := store.List()
	if err != nil {
		nodesError(w, r, err)
		return
	}
	render.JSON(w, r, view)
}

func previewNodes(w http.ResponseWriter, r *http.Request) {
	var body nodesImportRequest
	if !decodeNodesImport(w, r, &body) {
		return
	}
	store, err := currentNodeStore()
	if err != nil {
		nodesError(w, r, err)
		return
	}
	preview, err := store.PreviewImport(body.Revision, []byte(body.Content))
	if err != nil {
		nodesError(w, r, err)
		return
	}
	render.JSON(w, r, preview)
}

func importNodes(w http.ResponseWriter, r *http.Request) {
	var body nodesImportRequest
	if !decodeNodesImport(w, r, &body) {
		return
	}
	store, err := currentNodeStore()
	if err != nil {
		nodesError(w, r, err)
		return
	}
	result, err := store.Import(body.Revision, []byte(body.Content))
	if err != nil {
		nodesError(w, r, err)
		return
	}
	if err := applyCurrentConfig(); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, render.M{"message": "nodes were written, but reloading mihomo config failed: " + err.Error()})
		return
	}
	render.JSON(w, r, result)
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
	store, err := currentNodeStore()
	if err != nil {
		nodesError(w, r, err)
		return
	}
	result, err := store.Update(body.Revision, name, []byte(body.Content))
	if err != nil {
		nodesError(w, r, err)
		return
	}
	if err := applyCurrentConfig(); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, render.M{"message": "node was updated, but reloading mihomo config failed: " + err.Error()})
		return
	}
	render.JSON(w, r, result)
}

func deleteNode(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if strings.TrimSpace(name) == "" {
		badRequest(w, r, "node name is required")
		return
	}
	var body nodesDeleteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		badRequest(w, r, "malformed request body: "+err.Error())
		return
	}
	if body.Revision == "" {
		badRequest(w, r, "revision is required; read the node list first and quote what it returned")
		return
	}
	store, err := currentNodeStore()
	if err != nil {
		nodesError(w, r, err)
		return
	}
	result, err := store.Delete(body.Revision, name)
	if err != nil {
		nodesError(w, r, err)
		return
	}
	if err := applyCurrentConfig(); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, render.M{"message": "node was deleted, but reloading mihomo config failed: " + err.Error()})
		return
	}
	render.JSON(w, r, result)
}

func decodeNodesImport(w http.ResponseWriter, r *http.Request, body *nodesImportRequest) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, nodes.MaxImportBytes+64<<10)).Decode(body); err != nil {
		badRequest(w, r, "malformed request body: "+err.Error())
		return false
	}
	if body.Revision == "" {
		badRequest(w, r, "revision is required; read the node list first and quote what it returned")
		return false
	}
	if strings.TrimSpace(body.Content) == "" {
		badRequest(w, r, "content is required")
		return false
	}
	if len(body.Content) > nodes.MaxImportBytes {
		badRequest(w, r, "content exceeds the 1 MiB import limit")
		return false
	}
	return true
}

func applyCurrentConfig() error {
	cfg, err := executor.ParseWithPath(C.Path.Config())
	if err != nil {
		return err
	}
	executor.ApplyConfig(cfg, true)
	return nil
}

func nodesError(w http.ResponseWriter, r *http.Request, err error) {
	var conflict *nodes.RevisionConflictError
	switch {
	case errors.As(err, &conflict):
		render.Status(r, http.StatusConflict)
		render.JSON(w, r, render.M{"message": "the mihomo config changed since it was read", "revision": conflict.Current})
	case errors.Is(err, nodes.ErrInvalidInput):
		badRequest(w, r, err.Error())
	default:
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, render.M{"message": err.Error()})
	}
}
