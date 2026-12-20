package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
	"gopkg.in/yaml.v3"
)

func fallbackRouter() http.Handler {
	r := chi.NewRouter()
	r.Use(noStore)
	r.Get("/", getFallback)
	r.Put("/", putFallback)
	return r
}

var isFallbackGroupAvailable = tunnel.IsClientRouteProxy

type fallbackView struct {
	Revision string `json:"revision"`
	Group    string `json:"group"`
}

type fallbackWriteRequest struct {
	Revision string `json:"revision"`
	Group    string `json:"group"`
}

func getFallback(w http.ResponseWriter, r *http.Request) {
	view, err := readFallbackView(C.Path.Config())
	if err != nil {
		fallbackError(w, r, err)
		return
	}
	render.JSON(w, r, view)
}

func putFallback(w http.ResponseWriter, r *http.Request) {
	var body fallbackWriteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		badRequest(w, r, "malformed request body: "+err.Error())
		return
	}
	view, err := setFallbackGroup(C.Path.Config(), body.Revision, body.Group)
	if err != nil {
		fallbackError(w, r, err)
		return
	}
	if err := applyCurrentConfig(); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, render.M{"message": "fallback was written, but reloading mihomo config failed: " + err.Error()})
		return
	}
	render.JSON(w, r, view)
}

func readFallbackView(path string) (fallbackView, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fallbackView{}, err
	}
	doc, rules, err := parseFallbackDocument(raw)
	if err != nil {
		return fallbackView{}, err
	}
	group, ok := terminalMatchGroup(rules)
	if !ok {
		return fallbackView{}, fmt.Errorf("%w: terminal MATCH rule was not found", errInvalidFallback)
	}
	_ = doc
	return fallbackView{Revision: revisionOfBytes(raw), Group: group}, nil
}

func setFallbackGroup(path, expectedRevision, group string) (fallbackView, error) {
	if strings.TrimSpace(expectedRevision) == "" {
		return fallbackView{}, fmt.Errorf("%w: revision is required", errInvalidFallback)
	}
	group = strings.TrimSpace(group)
	if group == "" {
		return fallbackView{}, fmt.Errorf("%w: group is required", errInvalidFallback)
	}
	if !isFallbackGroupAvailable(group) {
		return fallbackView{}, fmt.Errorf("%w: group %q is not an available real proxy", errInvalidFallback, group)
	}
	raw, info, err := readConfigFile(path)
	if err != nil {
		return fallbackView{}, err
	}
	if revision := revisionOfBytes(raw); revision != expectedRevision {
		return fallbackView{}, &fallbackRevisionConflict{Current: revision}
	}
	doc, rules, err := parseFallbackDocument(raw)
	if err != nil {
		return fallbackView{}, err
	}
	if !setTerminalMatchGroup(rules, group) {
		return fallbackView{}, fmt.Errorf("%w: terminal MATCH rule was not found", errInvalidFallback)
	}
	next, err := yaml.Marshal(doc)
	if err != nil {
		return fallbackView{}, err
	}
	if err := persistConfigFile(path, raw, next, info); err != nil {
		return fallbackView{}, err
	}
	return fallbackView{Revision: revisionOfBytes(next), Group: group}, nil
}

func parseFallbackDocument(raw []byte) (*yaml.Node, *yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("%w: config root must be a mapping", errInvalidFallback)
	}
	rules := mappingValue(doc.Content[0], "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return nil, nil, fmt.Errorf("%w: rules must be a sequence", errInvalidFallback)
	}
	return &doc, rules, nil
}

func terminalMatchGroup(rules *yaml.Node) (string, bool) {
	for i := len(rules.Content) - 1; i >= 0; i-- {
		fields := strings.Split(rules.Content[i].Value, ",")
		if len(fields) >= 2 && strings.EqualFold(strings.TrimSpace(fields[0]), "MATCH") {
			return strings.TrimSpace(fields[1]), true
		}
	}
	return "", false
}

func setTerminalMatchGroup(rules *yaml.Node, group string) bool {
	for i := len(rules.Content) - 1; i >= 0; i-- {
		fields := strings.Split(rules.Content[i].Value, ",")
		if len(fields) >= 2 && strings.EqualFold(strings.TrimSpace(fields[0]), "MATCH") {
			rules.Content[i].Value = "MATCH," + group
			return true
		}
	}
	return false
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func readConfigFile(path string) ([]byte, os.FileInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	return raw, info, nil
}

func persistConfigFile(path string, previous, next []byte, info os.FileInfo) error {
	backup := path + ".5gpn-fallback.bak"
	if err := os.WriteFile(backup, previous, info.Mode().Perm()); err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(backup, int(stat.Uid), int(stat.Gid))
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config.yaml.5gpn-fallback.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(next); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, info.Mode().Perm()); err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(tmpName, int(stat.Uid), int(stat.Gid))
	}
	return os.Rename(tmpName, path)
}

var errInvalidFallback = errors.New("5gpn/fallback: invalid request")

type fallbackRevisionConflict struct{ Current string }

func (e *fallbackRevisionConflict) Error() string { return "mihomo config changed since it was read" }

func fallbackError(w http.ResponseWriter, r *http.Request, err error) {
	var conflict *fallbackRevisionConflict
	switch {
	case errors.As(err, &conflict):
		render.Status(r, http.StatusConflict)
		render.JSON(w, r, render.M{"message": "the mihomo config changed since it was read", "revision": conflict.Current})
	case errors.Is(err, errInvalidFallback):
		badRequest(w, r, err.Error())
	default:
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, render.M{"message": err.Error()})
	}
}

func revisionOfBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}
