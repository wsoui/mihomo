package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/5gpn/configwriter"
	"github.com/metacubex/mihomo/5gpn/nodeinput"
	"github.com/metacubex/mihomo/log"
)

type errorOutput struct {
	Code     string `json:"code"`
	Error    string `json:"error"`
	Revision string `json:"revision,omitempty"`
}

var silenceLogsOnce sync.Once

// Main runs the command against the process standard streams.
func Main(args []string) {
	if code := Run(args, os.Stdin, os.Stdout); code != 0 {
		os.Exit(code)
	}
}

// Run executes one local node-management command and writes one JSON value.
func Run(args []string, stdin io.Reader, stdout io.Writer) int {
	silenceLogsOnce.Do(func() { log.SetLevel(log.SILENT) })
	if len(args) == 0 {
		return writeCLIError(stdout, fmtInvalid("a command is required"))
	}

	switch args[0] {
	case "list":
		flags := newFlagSet("list")
		configPath := flags.String("config", "", "operator-owned mihomo config path")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return writeCLIError(stdout, fmtInvalid("invalid list arguments"))
		}
		if managedCLIPath(*configPath) {
			return runManagedCLI(args[0], "", "", false, nil, stdout)
		}
		if err := allowLocalCLI(); err != nil {
			return writeCLIError(stdout, err)
		}
		store, err := New(*configPath)
		if err != nil {
			return writeCLIError(stdout, err)
		}
		view, err := store.List()
		if err != nil {
			return writeCLIError(stdout, err)
		}
		return writeJSON(stdout, view)

	case "import":
		flags := newFlagSet("import")
		configPath := flags.String("config", "", "operator-owned mihomo config path")
		revision := flags.String("revision", "", "raw config SHA-256")
		dryRun := flags.Bool("dry-run", false, "validate without writing")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return writeCLIError(stdout, fmtInvalid("invalid import arguments"))
		}
		content, err := io.ReadAll(io.LimitReader(stdin, MaxImportBytes+1))
		if err != nil {
			return writeCLIError(stdout, errors.New("read import content"))
		}
		if len(content) > MaxImportBytes {
			return writeCLIError(stdout, fmtInvalid("imported content exceeds 1 MiB"))
		}
		if managedCLIPath(*configPath) {
			return runManagedCLI("import", *revision, "", *dryRun, content, stdout)
		}
		if err := allowLocalCLI(); err != nil {
			return writeCLIError(stdout, err)
		}
		store, err := New(*configPath)
		if err != nil {
			return writeCLIError(stdout, err)
		}
		if *dryRun {
			preview, err := store.PreviewImport(*revision, content)
			if err != nil {
				return writeCLIError(stdout, err)
			}
			return writeJSON(stdout, preview)
		}
		result, err := store.Import(*revision, content)
		if err != nil {
			return writeCLIError(stdout, err)
		}
		return writeJSON(stdout, result)

	case "update":
		flags := newFlagSet("update")
		configPath := flags.String("config", "", "operator-owned mihomo config path")
		revision := flags.String("revision", "", "raw config SHA-256")
		name := flags.String("name", "", "existing static proxy name")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return writeCLIError(stdout, fmtInvalid("invalid update arguments"))
		}
		content, err := io.ReadAll(io.LimitReader(stdin, MaxImportBytes+1))
		if err != nil {
			return writeCLIError(stdout, errors.New("read update content"))
		}
		if len(content) > MaxImportBytes {
			return writeCLIError(stdout, fmtInvalid("updated node exceeds 1 MiB"))
		}
		if managedCLIPath(*configPath) {
			return runManagedCLI("update", *revision, *name, false, content, stdout)
		}
		if err := allowLocalCLI(); err != nil {
			return writeCLIError(stdout, err)
		}
		return writeCLIError(stdout, fmtInvalid("local node update is unavailable; use the managed writer"))

	case "delete":
		flags := newFlagSet("delete")
		configPath := flags.String("config", "", "operator-owned mihomo config path")
		revision := flags.String("revision", "", "raw config SHA-256")
		name := flags.String("name", "", "static proxy name")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return writeCLIError(stdout, fmtInvalid("invalid delete arguments"))
		}
		if managedCLIPath(*configPath) {
			return runManagedCLI("delete", *revision, *name, false, nil, stdout)
		}
		if err := allowLocalCLI(); err != nil {
			return writeCLIError(stdout, err)
		}
		store, err := New(*configPath)
		if err != nil {
			return writeCLIError(stdout, err)
		}
		result, err := store.Delete(*revision, *name)
		if err != nil {
			return writeCLIError(stdout, err)
		}
		return writeJSON(stdout, result)

	case "fallback":
		if len(args) < 2 {
			return writeCLIError(stdout, fmtInvalid("fallback requires get or set"))
		}
		return runFallbackCLI(args[1], args[2:], stdout)
	case "fallback-get", "fallback-set":
		return runFallbackCLI(strings.TrimPrefix(args[0], "fallback-"), args[1:], stdout)
	default:
		return writeCLIError(stdout, fmtInvalid("unknown command"))
	}
}

func newFlagSet(name string) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(io.Discard)
	return set
}

func fmtInvalid(message string) error {
	return &cliInputError{message: message}
}

type cliInputError struct {
	message string
}

func (e *cliInputError) Error() string { return e.message }
func (e *cliInputError) Unwrap() error { return ErrInvalidInput }

func writeCLIError(output io.Writer, err error) int {
	response := errorOutput{Code: "internal_error", Error: "node-management operation failed"}
	var conflict *RevisionConflictError
	var brokerConflict *configwriter.RevisionConflictError
	switch {
	case errors.As(err, &brokerConflict):
		response.Code = "revision_conflict"
		response.Error = "the mihomo config changed; read it again before retrying"
		response.Revision = brokerConflict.Current
	case errors.As(err, &conflict):
		response.Code = "revision_conflict"
		response.Error = "the mihomo config changed; read it again before retrying"
		response.Revision = conflict.Current
	case errors.Is(err, ErrInvalidInput):
		response.Code = "invalid_input"
		response.Error = err.Error()
	}
	_ = json.NewEncoder(output).Encode(response)
	return 1
}

func writeJSON(output io.Writer, value any) int {
	if err := json.NewEncoder(output).Encode(value); err != nil {
		return 1
	}
	return 0
}

// Managed paths never enter the legacy Store or its runtime constructors.
// A non-managed explicit operator path remains available only without root.
func managedCLIPath(path string) bool {
	if strings.TrimSpace(path) == "" {
		return true
	}
	absolute, err := filepath.Abs(path)
	return err == nil && filepath.Clean(absolute) == "/etc/5gpn/mihomo/config.yaml"
}
func allowLocalCLI() error {
	if cliEUID() == 0 {
		return fmtInvalid("root local parsing is disabled; use the managed broker under the authorized non-root service identity")
	}
	return nil
}

var cliEUID = os.Geteuid
var cliList = configwriter.ListNodesViaBroker
var cliMutate = configwriter.MutateViaBroker
var cliPreview = configwriter.PreviewImportViaBroker
var cliFallback = configwriter.GetFallbackViaBroker

func runFallbackCLI(command string, args []string, out io.Writer) int {
	flags := newFlagSet("fallback-" + command)
	configPath := flags.String("config", "", "operator-owned mihomo config path")
	switch command {
	case "get":
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
			return writeCLIError(out, fmtInvalid("invalid fallback get arguments"))
		}
		if !managedCLIPath(*configPath) {
			return writeCLIError(out, fmtInvalid("fallback commands require the managed config path"))
		}
		view, err := cliFallback(context.Background())
		if err != nil {
			return writeCLIError(out, err)
		}
		return writeJSON(out, view)
	case "set":
		revision := flags.String("revision", "", "fallback config SHA-256 prefix")
		group := flags.String("group", "", "real leaf proxy name")
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
			return writeCLIError(out, fmtInvalid("invalid fallback set arguments"))
		}
		if !managedCLIPath(*configPath) {
			return writeCLIError(out, fmtInvalid("fallback commands require the managed config path"))
		}
		if strings.TrimSpace(*revision) == "" || strings.TrimSpace(*group) == "" {
			return writeCLIError(out, fmtInvalid("fallback set requires revision and group"))
		}
		return runManagedCLI("fallback-set", *revision, strings.TrimSpace(*group), false, nil, out)
	default:
		return writeCLIError(out, fmtInvalid("fallback command must be get or set"))
	}
}

func runManagedCLI(command, revision, name string, dryRun bool, content []byte, out io.Writer) int {
	ctx := context.Background()
	if command == "list" {
		view, err := cliList(ctx)
		if err != nil {
			return writeCLIError(out, err)
		}
		return writeJSON(out, view)
	}
	if revision == "" {
		return writeCLIError(out, fmtInvalid("revision is required"))
	}
	var op configwriter.Operation
	var names []string
	switch command {
	case "import":
		raw, added, err := nodeinput.Normalize(content, false)
		names = added
		if err != nil {
			return writeCLIError(out, fmtInvalid("invalid node content"))
		}
		if dryRun {
			preview, err := cliPreview(ctx, revision, raw)
			if err != nil {
				return writeCLIError(out, err)
			}
			return writeJSON(out, preview)
		}
		op = configwriter.Import{Nodes: raw}
	case "update":
		raw, names, err := nodeinput.Normalize(content, true)
		if err != nil || len(names) != 1 || names[0] != name {
			return writeCLIError(out, fmtInvalid("update requires exactly one same-name node"))
		}
		op = configwriter.Update{Name: name, Node: raw}
	case "delete":
		op = configwriter.Delete{Name: name}
	case "fallback-set":
		op = configwriter.SetFallback{Group: name}
	default:
		return writeCLIError(out, fmtInvalid("unknown managed command"))
	}
	result, err := cliMutate(ctx, revision, op)
	// Preserve uncertain receipts as one JSON value, never replay or reload.
	payload := map[string]any{"request_id": result.RequestID, "save": result.Save, "runtime": "not_attempted", "revision": result.SavedRevision, "saved_revision": result.SavedRevision, "baseline_revision": result.BaselineRevision, "candidate_revision": result.CandidateRevision}
	if err != nil || result.Save != configwriter.Saved {
		payload["message"] = "save not confirmed; reconcile current revision before deliberate retry"
		var conflict *configwriter.RevisionConflictError
		if errors.As(err, &conflict) {
			payload["revision"] = conflict.Current
			payload["code"] = "revision_conflict"
		}
		_ = writeJSON(out, payload)
		return 1
	}
	if command == "import" {
		payload["added"] = names
	} else if command == "delete" {
		payload["removed"] = name
	} else if command == "update" {
		payload["updated"] = name
	} else if command == "fallback-set" {
		if len(result.SavedRevision) != 64 {
			payload["message"] = "broker returned an invalid saved revision"
			_ = writeJSON(out, payload)
			return 1
		}
		view, readErr := cliFallback(ctx)
		if readErr != nil || view.Revision != result.SavedRevision[:32] || view.Group != name {
			payload["message"] = "configuration saved; exact saved fallback projection unavailable"
			_ = writeJSON(out, payload)
			return 1
		}
		payload["revision"] = view.Revision
		payload["group"] = view.Group
		return writeJSON(out, payload)
	}
	view, readErr := cliList(ctx)
	if readErr != nil || view.Revision != result.SavedRevision {
		payload["message"] = "configuration saved; exact saved node projection unavailable"
		_ = writeJSON(out, payload)
		return 1
	}
	payload["nodes"] = view.Nodes
	return writeJSON(out, payload)
}
