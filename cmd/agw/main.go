package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/analytics"
	"github.com/agent-workbench/agent-workbench/internal/board"
	"github.com/agent-workbench/agent-workbench/internal/configstudio"
	"github.com/agent-workbench/agent-workbench/internal/executil"
	"github.com/agent-workbench/agent-workbench/internal/gc"
	"github.com/agent-workbench/agent-workbench/internal/gitops"
	"github.com/agent-workbench/agent-workbench/internal/handoff"
	"github.com/agent-workbench/agent-workbench/internal/mcp"
	"github.com/agent-workbench/agent-workbench/internal/project"
	"github.com/agent-workbench/agent-workbench/internal/redaction"
	"github.com/agent-workbench/agent-workbench/internal/search"
	"github.com/agent-workbench/agent-workbench/internal/security"
	"github.com/agent-workbench/agent-workbench/internal/server"
	"github.com/agent-workbench/agent-workbench/internal/snapshots"
	"github.com/agent-workbench/agent-workbench/internal/validators"
)

var version = "0.3.0"

func main() {
	_ = executil.CloseNonStdioFDsOnExec()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "project":
		return runProject(args[1:], stdout, stderr)
	case "config":
		return runConfig(args[1:], stdout, stderr)
	case "checkpoint":
		return runCheckpoint(args[1:], stdout, stderr)
	case "validator":
		return runValidator(args[1:], stdout, stderr)
	case "handoff":
		return runHandoff(args[1:], stdout, stderr)
	case "board":
		return runBoard(args[1:], stdout, stderr)
	case "search":
		return runSearch(args[1:], stdout, stderr)
	case "stats":
		return runStats(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(args[1:], stdout, stderr)
	case "gc":
		return runGC(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "agw %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Agent Workbench (agw) — v0.3 (Phase 1 + Phase 1.2 + Phase 2A–2D + Phase 3A–3B)")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  agw serve [--port 47821] [--enable-personal-reads] [--enable-work-reads]")
	fmt.Fprintln(w, "  agw project <list|add|rebind|inspect|remove> [flags]")
	fmt.Fprintln(w, "  agw config <list|add|inspect|snapshot|restore|remove> [flags]")
	fmt.Fprintln(w, "  agw checkpoint <create|notes> [flags]")
	fmt.Fprintln(w, "  agw validator <add|list|disable|run> [flags]")
	fmt.Fprintln(w, "  agw handoff <preview|recover|export> [flags]")
	fmt.Fprintln(w, "  agw board [--scope personal|work] [--project <id>] [--drift] [--git] [--json]")
	fmt.Fprintln(w, "  agw search [--scope personal|work] [--kind project|task|checklist|config] [--limit 25] [--rebuild] [--json] <query>")
	fmt.Fprintln(w, "  agw stats [<add-root|list-roots|disable-root>] [flags]")
	fmt.Fprintln(w, "  agw mcp serve --scope <personal|work>")
	fmt.Fprintln(w, "  agw gc --scope <personal|work> [--apply] [--max-age-days 30] [--prune-snapshots] [--json]")
	fmt.Fprintln(w, "  agw doctor [--port 47821]")
	fmt.Fprintln(w, "  agw version")
}

func openStore() (*project.Store, error) {
	stateDir, err := project.DefaultStateDir()
	if err != nil {
		return nil, err
	}
	return project.NewStore(stateDir)
}

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

type argvListFlag []string

func (a *argvListFlag) String() string {
	return strings.Join(*a, " ")
}

func (a *argvListFlag) Set(val string) error {
	*a = append(*a, val)
	return nil
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", security.DefaultPort, "loopback port to bind (127.0.0.1:<port>)")
	enablePersonal := fs.Bool("enable-personal-reads", false, "enable HTTP access (reads + checkpoints/handoffs) for personal scope (WARNING: loopback TCP has no user identity; any reachable local process can access enabled personal scope)")
	enableWork := fs.Bool("enable-work-reads", false, "enable HTTP access (reads + checkpoints/handoffs) for work scope (WARNING: loopback TCP has no user identity; any reachable local process can access enabled work scope)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	auth, err := (security.Config{Port: *port}).Validate()
	if err != nil {
		fmt.Fprintf(stderr, "configuration error: %v\n", err)
		return 2
	}

	var store *project.Store
	if *enablePersonal || *enableWork {
		store, err = openStore()
		if err != nil {
			fmt.Fprintf(stderr, "failed to open registry store: %v\n", err)
			return 1
		}
	}

	ln, err := net.Listen("tcp", auth.ListenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "failed to bind %s: %v\n", auth.ListenAddr, err)
		fmt.Fprintf(stderr, "hint: another process may own port %d; retry with `agw serve --port <other-port>`\n", auth.Port)
		return 1
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv, err := server.NewWithOptions(auth, version, nil, logger, server.Options{
		Store:               store,
		EnablePersonalReads: *enablePersonal,
		EnableWorkReads:     *enableWork,
	})
	if err != nil {
		_ = ln.Close()
		fmt.Fprintf(stderr, "failed to initialize server: %v\n", err)
		return 1
	}

	httpSrv := srv.NewHTTPServer()
	fmt.Fprintf(stdout, "Agent Workbench %s listening on %s (browser: %s, instance: %s)\n",
		version, auth.ListenAddr, auth.CanonicalOrigin, srv.InstanceID())

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		fmt.Fprintf(stdout, "received %s, shutting down...\n", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(ctx); err != nil {
			fmt.Fprintf(stderr, "shutdown error: %v\n", err)
			return 1
		}
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "server error: %v\n", err)
			return 1
		}
		return 0
	}
}

func runProject(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agw project <list|add|rebind|inspect|remove> [flags]")
		return 2
	}
	switch args[0] {
	case "list":
		return runProjectList(args[1:], stdout, stderr)
	case "add":
		return runProjectAdd(args[1:], stdout, stderr)
	case "rebind":
		return runProjectRebind(args[1:], stdout, stderr)
	case "inspect":
		return runProjectInspect(args[1:], stdout, stderr)
	case "remove":
		return runProjectRemove(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown project subcommand %q\n", args[0])
		return 2
	}
}

func runProjectList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("project list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "filter scope (personal|work)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	var scopes []project.Scope
	if *scopeStr != "" {
		sc := project.Scope(*scopeStr)
		if !project.ValidScope(sc) {
			fmt.Fprintf(stderr, "invalid scope %q\n", *scopeStr)
			return 2
		}
		scopes = append(scopes, sc)
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	projects, err := store.ListProjects(scopes...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *jsonOut {
		if projects == nil {
			projects = []project.Project{}
		}
		_ = json.NewEncoder(stdout).Encode(map[string]any{"projects": projects})
		return 0
	}
	if len(projects) == 0 {
		fmt.Fprintln(stdout, "no projects registered")
		return 0
	}
	for _, p := range projects {
		fmt.Fprintf(stdout, "%s\t%s\t%s\trev=%d\t%s\n", p.ID, p.Scope, p.Name, p.RegistrationRevision, p.RepoPath)
	}
	return 0
}

func runProjectAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("project add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "scope (personal|work)")
	name := fs.String("name", "", "project name")
	repoPath := fs.String("path", "", "git repository root path")
	classification := fs.String("classification", "", "default_classification (sensitive|internal|general_development|personal)")
	var agents stringListFlag
	var configRoots stringListFlag
	fs.Var(&agents, "agent", "allowed agent (repeatable or comma-separated)")
	fs.Var(&configRoots, "config-root", "config root id (repeatable or comma-separated)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	proj, err := store.AddProject(project.AddProjectInput{
		Scope:                 project.Scope(*scopeStr),
		Name:                  *name,
		RepoPath:              *repoPath,
		AllowedAgents:         agents,
		ConfigRootIDs:         configRoots,
		DefaultClassification: *classification,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(proj)
		return 0
	}
	fmt.Fprintf(stdout, "registered %s (%s, %s, rev=%d)\n", proj.ID, proj.Scope, proj.RepoPath, proj.RegistrationRevision)
	return 0
}

func runProjectRebind(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("project rebind", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "project id (proj_...)")
	newPath := fs.String("path", "", "new git repository root path")
	expectedRev := fs.Int("expected-revision", 0, "expected current registration_revision")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	proj, err := store.RebindProject(project.RebindProjectInput{
		ID:               *id,
		NewRepoPath:      *newPath,
		ExpectedRevision: *expectedRev,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(proj)
		return 0
	}
	fmt.Fprintf(stdout, "rebound %s to %s (rev=%d)\n", proj.ID, proj.RepoPath, proj.RegistrationRevision)
	return 0
}

func runProjectInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("project inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "project id (proj_...)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	proj, err := store.GetProject(*id)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	res, inspErr := gitops.InspectWithOptions(context.Background(), proj.RepoPath, gitops.DefaultLimits(), gitops.InspectOptions{
		ExpectedRepoPath:     proj.RepoPath,
		ExpectedGitCommonDir: proj.GitCommonDir,
	})
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		if inspErr != nil {
			return 1
		}
		return 0
	}
	if inspErr != nil {
		fmt.Fprintf(stderr, "error: %v\n", inspErr)
		return 1
	}
	fmt.Fprintf(stdout, "%s\tbranch=%s\thead=%s\tstaged=%d\tunstaged=%d\tunmerged=%d\tuntracked=%d\tfingerprint=%s\n",
		proj.ID, res.GitState.Branch, res.GitState.Head, res.GitState.StagedCount, res.GitState.UnstagedCount,
		res.GitState.UnmergedCount, res.GitState.UntrackedCount, res.WorktreeFingerprint)
	return 0
}

func runProjectRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("project remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "project id (proj_...)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	removed, err := store.RemoveProject(strings.TrimSpace(*id))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(removed)
		return 0
	}
	fmt.Fprintf(stdout, "removed %s (%s, %s)\n", removed.ID, removed.Scope, removed.RepoPath)
	return 0
}

func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agw config <list|add|inspect|snapshot|restore|remove> [flags]")
		return 2
	}
	switch args[0] {
	case "list":
		return runConfigList(args[1:], stdout, stderr)
	case "add":
		return runConfigAdd(args[1:], stdout, stderr)
	case "inspect":
		return runConfigInspect(args[1:], stdout, stderr)
	case "snapshot":
		return runConfigSnapshot(args[1:], stdout, stderr)
	case "restore":
		return runConfigRestore(args[1:], stdout, stderr)
	case "remove":
		return runConfigRemove(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown config subcommand %q\n", args[0])
		return 2
	}
}

func runConfigRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "config root id (cfg_...)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	res, err := store.RemoveConfigRoot(strings.TrimSpace(*id))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "removed %s (%s, %s, pruned_projects=%d)\n", res.Root.ID, res.Root.Scope, res.Root.Tool, len(res.PrunedProjectIDs))
	return 0
}

func runConfigList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "filter scope (personal|work)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	var scopes []project.Scope
	if *scopeStr != "" {
		sc := project.Scope(*scopeStr)
		if !project.ValidScope(sc) {
			fmt.Fprintf(stderr, "invalid scope %q\n", *scopeStr)
			return 2
		}
		scopes = append(scopes, sc)
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	roots, err := store.ListConfigRoots(scopes...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *jsonOut {
		if roots == nil {
			roots = []project.ConfigRoot{}
		}
		_ = json.NewEncoder(stdout).Encode(map[string]any{"config_roots": roots})
		return 0
	}
	if len(roots) == 0 {
		fmt.Fprintln(stdout, "no config roots registered")
		return 0
	}
	for _, r := range roots {
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\toptional=%t\t%s\n", r.ID, r.Scope, r.Tool, r.Surface, r.Optional, r.LogicalPath)
	}
	return 0
}

func runConfigInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "config root id (cfg_...)")
	fileID := fs.String("file", "", "relative file_id to read or diff")
	diffMode := fs.Bool("diff", false, "show git diff for --file")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := configstudio.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *diffMode && *fileID == "" {
		fmt.Fprintln(stderr, "error: --diff requires --file")
		return 2
	}

	if *fileID != "" {
		if *diffMode {
			res, err := svc.DiffFile(*id, *fileID)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			if *jsonOut {
				_ = json.NewEncoder(stdout).Encode(res)
				return 0
			}
			if res.Note != "" {
				fmt.Fprintln(stdout, res.Note)
			}
			fmt.Fprint(stdout, res.Diff)
			return 0
		}
		res, err := svc.ReadFile(*id, *fileID)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(res)
			return 0
		}
		fmt.Fprint(stdout, res.Content)
		return 0
	}

	insp, err := svc.InspectRoot(*id)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(insp)
		return 0
	}
	fmt.Fprintf(stdout, "%s\tfs=%s\tbadge=%s\tfiles=%d (truncated=%t)\n",
		insp.Root.ID, insp.FSType, insp.RootOwnership.UIBadge, insp.FilesTotal, insp.FilesTruncated)
	for _, w := range insp.Warnings {
		fmt.Fprintf(stdout, "  warning: %s\n", w)
	}
	for _, f := range insp.Files {
		fmt.Fprintf(stdout, "  %s\tbrowse=%t\tpolicy=%s\tbadge=%s\n",
			f.FileID, f.BrowseAllowed, f.Ownership.WritePolicy, f.Ownership.UIBadge)
	}
	if insp.RootOwnership.DriftStatus != configstudio.DriftExpected && insp.RootOwnership.UIBadge != configstudio.BadgeMissingOptional {
		return 1
	}
	return 0
}

func runConfigAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "scope (personal|work)")
	tool := fs.String("tool", "", "tool (kiro-cli|kiro-ide|claude-code|codex-cli|codex-web|agy-cli|agy-desktop)")
	surface := fs.String("surface", string(project.SurfaceWSLCLI), "surface (wsl_cli|windows_desktop|project_local)")
	cfgPath := fs.String("path", "", "config directory path")
	var includeGlobs, excludeGlobs, snapshotExcludeGlobs stringListFlag
	fs.Var(&includeGlobs, "include-glob", "include glob (repeatable or comma-separated)")
	fs.Var(&excludeGlobs, "exclude-glob", "exclude glob (repeatable or comma-separated)")
	fs.Var(&snapshotExcludeGlobs, "snapshot-exclude-glob", "snapshot exclude glob (repeatable or comma-separated)")
	optional := fs.Bool("optional", false, "allow registering a not-yet-created directory")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cr, err := store.AddConfigRoot(project.AddConfigRootInput{
		Scope:                project.Scope(*scopeStr),
		Tool:                 *tool,
		Surface:              project.Surface(*surface),
		Path:                 *cfgPath,
		IncludeGlobs:         includeGlobs,
		ExcludeGlobs:         excludeGlobs,
		SnapshotExcludeGlobs: snapshotExcludeGlobs,
		Optional:             *optional,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(cr)
		return 0
	}
	fmt.Fprintf(stdout, "registered %s (%s, %s, %s)\n", cr.ID, cr.Scope, cr.Tool, cr.LogicalPath)
	return 0
}

func runConfigSnapshot(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config snapshot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "config root id (cfg_...)")
	reason := fs.String("reason", "", "optional snapshot reason")
	listMode := fs.Bool("list", false, "list existing snapshots for --id")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	csSvc, err := configstudio.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	snapSvc, err := snapshots.NewService(store, csSvc)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *listMode {
		snaps, err := snapSvc.ListSnapshots(*id)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"snapshots": snaps})
			return 0
		}
		if len(snaps) == 0 {
			fmt.Fprintln(stdout, "no snapshots recorded")
			return 0
		}
		for _, s := range snaps {
			fmt.Fprintf(stdout, "%s\tcommit=%s\tfiles=%d\tcomplete=%t\t%s\n",
				s.ID, s.ImmutableCommitSHA[:min(12, len(s.ImmutableCommitSHA))], len(s.FileManifest), s.ManifestComplete, s.CreatedAt.Format(time.RFC3339))
		}
		return 0
	}

	snap, err := snapSvc.CreateSnapshot(snapshots.CreateSnapshotInput{
		RootID: *id,
		Reason: *reason,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(snap)
		return 0
	}
	fmt.Fprintf(stdout, "snapshot %s (root=%s, commit=%s, files=%d, complete=%t)\n",
		snap.ID, snap.RootID, snap.ImmutableCommitSHA[:min(12, len(snap.ImmutableCommitSHA))], len(snap.FileManifest), snap.ManifestComplete)
	for _, w := range snap.CaptureWarnings {
		fmt.Fprintf(stdout, "  warning: %s\n", w)
	}
	return 0
}

func runConfigRestore(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	previewMode := fs.Bool("preview", false, "create a single-file RestorePreview")
	executeMode := fs.Bool("execute", false, "execute a single-file restore from --preview-id")
	id := fs.String("id", "", "config root id (cfg_...) for --preview")
	fileID := fs.String("file", "", "relative file_id for --preview")
	source := fs.String("source", configstudio.SourceStorePrivateConfigsGit, "source store (private_configs_git|native_repo_git)")
	snapshotID := fs.String("snapshot", "", "snapshot id (snap_...) for private_configs_git")
	commitSHA := fs.String("commit", "", "commit SHA/ref for native_repo_git (default HEAD)")
	previewID := fs.String("preview-id", "", "restore preview id (rst_...) for --execute")
	confirmStopped := fs.Bool("confirm-agent-stopped", false, "confirm target AI agent is stopped before restore")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *previewMode == *executeMode {
		fmt.Fprintln(stderr, "error: pass exactly one of --preview or --execute")
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	csSvc, err := configstudio.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	snapSvc, err := snapshots.NewService(store, csSvc)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	restoreSvc, err := configstudio.NewRestoreService(store, csSvc, snapSvc.AsRestoreSnapshotStore())
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *previewMode {
		prev, err := restoreSvc.CreateRestorePreview(configstudio.CreateRestorePreviewInput{
			RootID:      *id,
			FileID:      *fileID,
			SourceStore: *source,
			SnapshotID:  *snapshotID,
			CommitSHA:   *commitSHA,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(prev)
			return 0
		}
		fmt.Fprintf(stdout, "preview %s (root=%s, tool=%s, surface=%s, logical_path=%s, reg_rev=%d, file=%s, target=%s, ownership=%s/%s/%s/%s/%s/%s (%s), source=%s, source_repo_or_root_id=%s, entry=%s, commit=%s, current=%s, replacement=%s, expires=%s)\n",
			prev.PreviewID, prev.RootID, prev.Tool, prev.Surface, prev.LogicalPath, prev.RegistrationRevision, prev.FileID, prev.TargetResolvedPath,
			prev.Ownership.FSKind, prev.Ownership.ResolutionStatus, prev.Ownership.GitProvenance, prev.Ownership.ConfigProvenance, prev.Ownership.DriftStatus, prev.Ownership.WritePolicy, prev.Ownership.UIBadge,
			prev.SourceStore, prev.SourceRepoOrRootID, prev.SourceManifestEntry, prev.SnapshotCommitSHA, prev.ExpectedCurrentSHA256, prev.ReplacementSHA256, prev.ExpiresAt.Format(time.RFC3339))
		if prev.HasDiff {
			fmt.Fprint(stdout, prev.Diff)
		}
		fmt.Fprintf(stdout, "execute: agw config restore --execute --preview-id %s --confirm-agent-stopped\n", prev.PreviewID)
		return 0
	}

	res, err := restoreSvc.ExecuteRestore(configstudio.ExecuteRestoreInput{
		PreviewID:                 *previewID,
		ConfirmTargetAgentStopped: *confirmStopped,
	})
	if err != nil {
		if *jsonOut && res.Renamed {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"result": res, "error": err.Error()})
			return 1
		}
		if res.BackupSnapshotID != "" {
			fmt.Fprintf(stderr, "backup: %s (renamed=%t)\n", res.BackupSnapshotID, res.Renamed)
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "restored %s (backup=%s, renamed=%t, verified=%t, sha256=%s)\n",
		res.TargetResolvedPath, res.BackupSnapshotID, res.Renamed, res.PostWriteVerified, res.AppliedSHA256)
	return 0
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", security.DefaultPort, "configured loopback port to check")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	auth, err := (security.Config{Port: *port}).Validate()
	if err != nil {
		fmt.Fprintf(stderr, "FAIL: %v\n", err)
		return 2
	}

	exitCode := 0
	gitStatus := "ok"
	gitCtx, gitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	gitCmd := exec.CommandContext(gitCtx, "git", "--version")
	gitCmd.Env = executil.SanitizedGitEnv()
	executil.ConfigureProcessGroup(gitCmd, 0)
	gitOut := &executil.BoundedBuffer{Limit: 4 << 10, OnTruncate: gitCancel}
	gitErrBuf := &executil.BoundedBuffer{Limit: 4 << 10, OnTruncate: gitCancel}
	gitCmd.Stdout = gitOut
	gitCmd.Stderr = gitErrBuf
	gitErr := gitCmd.Run()
	gitCancel()
	if gitOut.Truncated() || gitErrBuf.Truncated() {
		gitStatus = "error (git --version output exceeded 4096 bytes)"
		exitCode = 1
	} else if gitErr != nil {
		gitStatus = fmt.Sprintf("error (%v)", gitErr)
		exitCode = 1
	} else {
		gitStatus = strings.TrimSpace(gitOut.String())
	}

	stateDir, stateErr := project.DefaultStateDir()
	registryStatus := "uninitialized"
	if stateErr != nil {
		stateDir = fmt.Sprintf("error (%v)", stateErr)
		registryStatus = "error"
		exitCode = 1
	} else if store, err := project.NewStore(stateDir); err != nil {
		registryStatus = fmt.Sprintf("error (%v)", err)
		exitCode = 1
	} else {
		pInsp, pErr := store.InspectScopeReadOnly(project.ScopePersonal)
		wInsp, wErr := store.InspectScopeReadOnly(project.ScopeWork)
		if pErr != nil || wErr != nil {
			registryStatus = fmt.Sprintf("error (personal=%v, work=%v)", pErr, wErr)
			exitCode = 1
		} else if !pInsp.Exists && !wInsp.Exists {
			registryStatus = "uninitialized (read-only check; zero files created)"
		} else {
			unhealthy := append(append([]string{}, pInsp.UnhealthyRoots...), wInsp.UnhealthyRoots...)
			if len(unhealthy) > 0 {
				registryStatus = fmt.Sprintf("unhealthy (%d broken roots: %s)", len(unhealthy), strings.Join(unhealthy, "; "))
				exitCode = 1
			} else {
				registryStatus = fmt.Sprintf("ok (personal=%d projects/%d configs/%d tasks/%d usage_roots, work=%d projects/%d configs/%d tasks/%d usage_roots)",
					pInsp.Projects, pInsp.ConfigRoots, pInsp.Tasks, pInsp.UsageRoots,
					wInsp.Projects, wInsp.ConfigRoots, wInsp.Tasks, wInsp.UsageRoots)
			}
		}
	}

	fmt.Fprintf(stdout, "agw doctor (v0.3)\n")
	fmt.Fprintf(stdout, "  version          : %s\n", version)
	fmt.Fprintf(stdout, "  go runtime       : %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(stdout, "  git runtime      : %s\n", gitStatus)
	fmt.Fprintf(stdout, "  listen_addr      : %s\n", auth.ListenAddr)
	fmt.Fprintf(stdout, "  canonical_origin : %s\n", auth.CanonicalOrigin)
	fmt.Fprintf(stdout, "  state_dir        : %s\n", stateDir)
	fmt.Fprintf(stdout, "  registry         : %s\n", registryStatus)
	fmt.Fprintf(stdout, "  http_reads       : disabled by default (opt-in via --enable-personal-reads / --enable-work-reads)\n")
	return exitCode
}

// maxNotesInputBytes caps advisory-notes JSON from files, stdin, or inline flags.
const maxNotesInputBytes = 128 << 10

func loadAdvisoryNotesFlag(notesFile, notesJSON string) (*handoff.AdvisoryNotes, error) {
	return loadAdvisoryNotesFlagWithStdin(notesFile, notesJSON, os.Stdin)
}

func loadAdvisoryNotesFlagWithStdin(notesFile, notesJSON string, stdin io.Reader) (*handoff.AdvisoryNotes, error) {
	if notesFile != "" && notesJSON != "" {
		return nil, fmt.Errorf("pass only one of --notes-file or --notes-json")
	}
	if notesFile == "" && notesJSON == "" {
		return nil, nil
	}
	var raw []byte
	switch {
	case notesFile != "":
		f, err := os.Open(notesFile)
		if err != nil {
			return nil, fmt.Errorf("read notes-file: %w", err)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxNotesInputBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read notes-file: %w", err)
		}
		raw = data
	case notesJSON == "-":
		data, err := io.ReadAll(io.LimitReader(stdin, maxNotesInputBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read stdin notes-json: %w", err)
		}
		raw = data
	default:
		raw = []byte(notesJSON)
	}
	if len(raw) > maxNotesInputBytes {
		return nil, fmt.Errorf("advisory notes input exceeds %d bytes", maxNotesInputBytes)
	}

	var notes handoff.AdvisoryNotes
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&notes); err != nil {
		return nil, fmt.Errorf("invalid advisory notes JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("trailing data in advisory notes JSON")
	}
	if err := notes.Validate(); err != nil {
		return nil, err
	}
	return &notes, nil
}

func runCheckpoint(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agw checkpoint <create|notes> [flags]")
		return 2
	}
	switch args[0] {
	case "create":
		return runCheckpointCreate(args[1:], stdout, stderr)
	case "notes":
		return runCheckpointNotes(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown checkpoint subcommand %q\n", args[0])
		return 2
	}
}

func runCheckpointCreate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("checkpoint create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projID := fs.String("project", "", "registered project id (proj_...)")
	taskRef := fs.String("task", "", "external task reference (e.g. PROJ-123)")
	notesFile := fs.String("notes-file", "", "path to JSON file with advisory notes")
	notesJSON := fs.String("notes-json", "", "advisory notes JSON (or - for stdin)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	notes, err := loadAdvisoryNotesFlag(*notesFile, *notesJSON)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := handoff.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	chk, err := svc.CreateCheckpoint(context.Background(), handoff.CreateCheckpointInput{
		ProjectID:     *projID,
		TaskRef:       *taskRef,
		AdvisoryNotes: notes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(chk)
		return 0
	}
	fmt.Fprintf(stdout, "checkpoint %s (project=%s, task=%s, complete=%t, head=%s)\n",
		chk.ID, chk.ProjectID, chk.TaskID, chk.CaptureComplete, chk.GitState.Head)
	return 0
}

func runCheckpointNotes(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("checkpoint notes", flag.ContinueOnError)
	fs.SetOutput(stderr)
	chkID := fs.String("id", "", "checkpoint id (chk_...)")
	expectedRev := fs.Int("expected-revision", 0, "expected current notes_revision")
	notesFile := fs.String("notes-file", "", "path to JSON file with advisory notes")
	notesJSON := fs.String("notes-json", "", "advisory notes JSON (or - for stdin)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	notes, err := loadAdvisoryNotesFlag(*notesFile, *notesJSON)
	if err != nil || notes == nil {
		if err == nil {
			err = fmt.Errorf("--notes-file or --notes-json is required")
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := handoff.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	chk, err := svc.UpdateCheckpointNotes(handoff.UpdateNotesInput{
		CheckpointID:          *chkID,
		ExpectedNotesRevision: *expectedRev,
		AdvisoryNotes:         *notes,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(chk)
		return 0
	}
	rev := 0
	if chk.Notes != nil {
		rev = chk.Notes.NotesRevision
	}
	fmt.Fprintf(stdout, "updated notes on %s (notes_revision=%d)\n", chk.ID, rev)
	return 0
}

func runHandoff(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agw handoff <preview|recover|export> [flags]")
		return 2
	}
	switch args[0] {
	case "preview":
		return runHandoffPreview(args[1:], stdout, stderr)
	case "recover":
		return runHandoffRecover(args[1:], stdout, stderr)
	case "export":
		return runHandoffExport(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown handoff subcommand %q\n", args[0])
		return 2
	}
}

func runHandoffPreview(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("handoff preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projID := fs.String("project", "", "registered project id (proj_...)")
	taskRef := fs.String("task", "", "external task reference")
	srcChkID := fs.String("checkpoint", "", "source checkpoint id (optional; defaults to latest)")
	srcAgent := fs.String("source-agent", "", "source agent id")
	dstAgent := fs.String("target-agent", "", "target agent id")
	mode := fs.String("mode", handoff.ModeStandard, "handoff mode (quick|standard|detailed)")
	classification := fs.String("classification", "", "requested classification override (cannot downgrade)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := handoff.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	hof, err := svc.GenerateHandoffPreview(context.Background(), handoff.HandoffPreviewInput{
		ProjectID:          *projID,
		TaskRef:            *taskRef,
		SourceCheckpointID: *srcChkID,
		SourceAgent:        *srcAgent,
		TargetAgent:        *dstAgent,
		Mode:               *mode,
		Classification:     *classification,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(hof)
		return 0
	}
	fmt.Fprintf(stdout, "handoff %s (kind=%s, scope=%s, classification=%s, tokens~%d)\n\n%s",
		hof.ID, hof.HandoffKind, hof.Scope, hof.Classification, hof.EstimatedTokens, hof.MarkdownPreview)
	return 0
}

func runHandoffRecover(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("handoff recover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projID := fs.String("project", "", "registered project id (proj_...)")
	taskRef := fs.String("task", "", "external task reference")
	srcAgent := fs.String("source-agent", "", "source agent id")
	dstAgent := fs.String("target-agent", "", "target agent id")
	mode := fs.String("mode", handoff.ModeStandard, "handoff mode (quick|standard|detailed)")
	classification := fs.String("classification", "", "requested classification override (cannot downgrade)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := handoff.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	hof, err := svc.RecoverHandoff(context.Background(), handoff.RecoverHandoffInput{
		ProjectID:      *projID,
		TaskRef:        *taskRef,
		SourceAgent:    *srcAgent,
		TargetAgent:    *dstAgent,
		Mode:           *mode,
		Classification: *classification,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(hof)
		return 0
	}
	fmt.Fprintf(stdout, "recovery handoff %s (live_checkpoint=%s, scope=%s, classification=%s, tokens~%d)\n\n%s",
		hof.ID, hof.LiveCheckpointID, hof.Scope, hof.Classification, hof.EstimatedTokens, hof.MarkdownPreview)
	return 0
}

func runHandoffExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("handoff export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	handoffID := fs.String("handoff", "", "handoff id (hof_...)")
	reportID := fs.String("report", "", "redaction report id (red_...)")
	channel := fs.String("channel", redaction.ChannelFile, "delivery channel (file|clipboard)")
	dstAgent := fs.String("target-agent", "", "target agent id (optional override)")
	approve := fs.Bool("approve", false, "approve clean, policy-permitted report for export")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	hofSvc, err := handoff.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	redSvc, err := redaction.NewService(store, hofSvc)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	redSvc = redSvc.WithClipboard(defaultClipboardWriter)

	repID := *reportID
	if repID == "" {
		rep, err := redSvc.PreviewRedaction(redaction.PreviewInput{
			HandoffID:       *handoffID,
			TargetAgent:     *dstAgent,
			DeliveryChannel: *channel,
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if !*approve {
			if *jsonOut {
				_ = json.NewEncoder(stdout).Encode(rep)
			} else if rep.ScanOutcome != redaction.OutcomePassed {
				fmt.Fprintf(stderr, "error: report %s failed redaction scan (%d findings)\n", rep.ID, len(rep.Findings))
				return 1
			} else if rep.BlockedByPolicy {
				fmt.Fprintf(stderr, "error: report %s blocked by policy: %s\n", rep.ID, strings.Join(rep.BlockReasons, "; "))
				return 1
			}
			fmt.Fprintf(stderr, "error: report %s requires explicit approval (--approve)\n", rep.ID)
			return 1
		}
		repID = rep.ID
	}

	res, err := redSvc.ExportHandoff(redaction.ExportInput{
		HandoffID:       *handoffID,
		ReportID:        repID,
		DeliveryChannel: *channel,
		TargetAgent:     *dstAgent,
		Approve:         *approve,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "exported %s (report=%s, handoff=%s, channel=%s, path=%s)\n",
		res.ExportID, res.ReportID, res.HandoffID, res.DeliveryChannel, res.ExportPath)
	return 0
}

func defaultClipboardWriter(payload string) error {
	candidates := [][]string{
		{"clip.exe"},
		{"wl-copy"},
		{"xclip", "-selection", "clipboard"},
	}
	for _, args := range candidates {
		path, err := exec.LookPath(args[0])
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, path, args[1:]...)
		cmd.Stdin = strings.NewReader(payload)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		runErr := cmd.Run()
		cancel()
		if runErr != nil {
			return fmt.Errorf("%s failed: %w", args[0], runErr)
		}
		return nil
	}
	return fmt.Errorf("no supported clipboard utility found (clip.exe, wl-copy, xclip)")
}

func runValidator(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agw validator <add|list|disable|run> [flags]")
		return 2
	}
	switch args[0] {
	case "add":
		return runValidatorAdd(args[1:], stdout, stderr)
	case "list":
		return runValidatorList(args[1:], stdout, stderr)
	case "disable":
		return runValidatorDisable(args[1:], stdout, stderr)
	case "run":
		return runValidatorRun(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown validator subcommand %q\n", args[0])
		return 2
	}
}

func openValidatorService() (*validators.Service, error) {
	store, err := openStore()
	if err != nil {
		return nil, err
	}
	hofSvc, err := handoff.NewService(store)
	if err != nil {
		return nil, err
	}
	return validators.NewService(store, hofSvc)
}

func runValidatorAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validator add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projID := fs.String("project", "", "project id (proj_...)")
	label := fs.String("label", "", "validator label")
	exePath := fs.String("exe", "", "resolved executable path outside repository")
	var fixedArgs argvListFlag
	fs.Var(&fixedArgs, "arg", "fixed validator argument (repeatable; preserves commas and spaces)")
	subdir := fs.String("subdir", "", "optional clean relative repository subdirectory")
	timeout := fs.Int("timeout", validators.DefaultTimeoutSeconds, "timeout seconds (1..120)")
	mode := fs.String("mode", validators.ModeTrustedRepoCLI, "execution mode (trusted_repo_cli)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	svc, err := openValidatorService()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	val, err := svc.AddValidator(validators.AddValidatorInput{
		ProjectID:         *projID,
		Label:             *label,
		Mode:              *mode,
		ExecutablePath:    *exePath,
		FixedArgv:         fixedArgs,
		WorktreeRelSubdir: *subdir,
		TimeoutSeconds:    *timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(val)
		return 0
	}
	fmt.Fprintf(stdout, "registered %s (project=%s, scope=%s, mode=%s, exe=%s, def_rev=%d, proj_rev=%d)\n",
		val.ID, val.ProjectID, val.Scope, val.Mode, val.ExecutableResolvedPath, val.DefinitionRevision, val.ProjectRegistrationRevision)
	return 0
}

func runValidatorList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validator list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projID := fs.String("project", "", "optional project id filter")
	scopeFlag := fs.String("scope", "", "optional scope filter (personal|work)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	var scopes []project.Scope
	if *scopeFlag != "" {
		sc := project.Scope(*scopeFlag)
		if !project.ValidScope(sc) {
			fmt.Fprintf(stderr, "invalid scope %q\n", *scopeFlag)
			return 2
		}
		scopes = []project.Scope{sc}
	}
	svc, err := openValidatorService()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	list, err := svc.ListValidators(*projID, scopes...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"validators": list})
		return 0
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no validators registered")
		return 0
	}
	for _, v := range list {
		state := "active"
		if v.Disabled {
			state = "disabled"
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\tdef_rev=%d\tproj_rev=%d\n",
			v.ID, v.Scope, v.ProjectID, v.Label, state, v.DefinitionRevision, v.ProjectRegistrationRevision)
	}
	return 0
}

func runValidatorDisable(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validator disable", flag.ContinueOnError)
	fs.SetOutput(stderr)
	valID := fs.String("id", "", "validator id (val_...)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	svc, err := openValidatorService()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	val, err := svc.DisableValidator(*valID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(val)
		return 0
	}
	fmt.Fprintf(stdout, "disabled %s (def_rev=%d)\n", val.ID, val.DefinitionRevision)
	return 0
}

func runValidatorRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validator run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projID := fs.String("project", "", "project id (proj_...)")
	valID := fs.String("id", "", "validator id (val_...)")
	chkID := fs.String("checkpoint", "", "optional checkpoint id to attach result (chk_...)")
	confirmExec := fs.Bool("confirm-exec", false, "confirm trusted-repo CLI validator execution")
	expProjRev := fs.Int("expected-project-revision", 0, "expected project registration_revision")
	expDefRev := fs.Int("expected-definition-revision", 0, "expected validator definition_revision")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	svc, err := openValidatorService()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	val, err := svc.GetValidator(*valID)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if !*confirmExec {
		fmt.Fprintf(stderr,
			"error: explicit confirmation required to run validator %s (%s) in %s mode (same-UID user process, scrubbed env, outside scope locks).\nRe-run with: agw validator run --project %s --id %s --expected-project-revision %d --expected-definition-revision %d --confirm-exec\n",
			val.ID, val.ExecutableResolvedPath, val.Mode, val.ProjectID, val.ID, val.ProjectRegistrationRevision, val.DefinitionRevision)
		return 1
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := svc.RunValidator(sigCtx, validators.RunValidatorInput{
		ProjectID:                  *projID,
		ValidatorID:                *valID,
		CheckpointID:               *chkID,
		ConfirmExec:                *confirmExec,
		ExpectedProjectRevision:    *expProjRev,
		ExpectedDefinitionRevision: *expDefRev,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(res)
		return 0
	}
	fmt.Fprintf(stdout, "validator %s status=%s exit=%d duration_ms=%d fp=%s attached=%t\n",
		res.Validator.ID, res.ObservedTest.Status, res.ObservedTest.ExitCode, res.ObservedTest.DurationMS,
		res.ObservedTest.TestWorktreeFingerprint, res.AttachedToCheckpoint)
	return 0
}

func runBoard(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("board", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "optional scope filter (personal|work)")
	projID := fs.String("project", "", "optional project id filter (proj_...)")
	drift := fs.Bool("drift", false, "compare checklist path references with Git status")
	gitSummary := fs.Bool("git", false, "include bounded live Git branch/commit/dirty summary")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	var scopes []project.Scope
	if s := strings.TrimSpace(*scopeStr); s != "" {
		sc := project.Scope(s)
		if !project.ValidScope(sc) {
			fmt.Fprintf(stderr, "error: invalid scope %q (must be personal or work)\n", s)
			return 2
		}
		scopes = []project.Scope{sc}
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	bSvc, err := board.NewService(store, hSvc)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	b, err := bSvc.Build(context.Background(), board.QueryOptions{
		ProjectID:       strings.TrimSpace(*projID),
		Drift:           *drift,
		Git:             *gitSummary,
		IncludeSpecDocs: true,
	}, scopes...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(b)
		return 0
	}

	fmt.Fprintf(stdout, "board: projects=%d tracked_tasks=%d checkpoints=%d handoffs=%d checklist=%d open / %d done (%d total)\n",
		b.Summary.ProjectCount, b.Summary.TrackedTaskCount, b.Summary.CheckpointCount, b.Summary.HandoffCount,
		b.Summary.ChecklistOpen, b.Summary.ChecklistDone, b.Summary.ChecklistTotal)
	for _, p := range b.Projects {
		warn := ""
		if !p.RepoAccessible {
			warn = fmt.Sprintf(" [repo:%s]", p.RepoWarning)
		}
		fmt.Fprintf(stdout, "\n[%s] %s (%s, class=%s)%s\n", p.Scope, p.Name, p.ProjectID, p.DefaultClassification, warn)
		if p.DriftStatus != "" {
			fmt.Fprintf(stdout, "  drift scan: %s\n", p.DriftStatus)
		}
		if p.GitSummary != nil {
			fmt.Fprintf(stdout, "  git: status=%s head=%s branch=%s sha=%s\n", p.GitSummary.Status, p.GitSummary.HeadState, p.GitSummary.Branch, p.GitSummary.HeadShortSHA)
		}
		for _, sd := range p.SpecDocs {
			fmt.Fprintf(stdout, "  spec %s (%s)\n", sd.RelPath, sd.Title)
		}
		for _, t := range p.TrackedTasks {
			chkInfo := "no-checkpoint"
			if t.LatestCheckpoint != nil {
				dirty := "clean"
				if t.LatestCheckpoint.Dirty {
					dirty = "dirty"
				}
				chkInfo = fmt.Sprintf("branch=%s %s tests=%s", t.LatestCheckpoint.Branch, dirty, t.LatestCheckpoint.ObservedTestStatus)
			}
			fmt.Fprintf(stdout, "  task %s (%s) class=%s chks=%d hofs=%d %s\n",
				t.ExternalRef, t.TaskID, t.Classification, t.CheckpointCount, t.HandoffCount, chkInfo)
		}
		for _, d := range p.ChecklistDocs {
			if d.Status != board.DocStatusOK {
				fmt.Fprintf(stdout, "  doc %s status=%s reason=%s\n", d.RelPath, d.Status, d.Reason)
				continue
			}
			trunc := ""
			if d.Truncated {
				trunc = " (truncated)"
			}
			fmt.Fprintf(stdout, "  doc %s open=%d done=%d total=%d%s\n", d.RelPath, d.OpenCount, d.DoneCount, d.TotalCount, trunc)
			for _, item := range d.Items {
				for _, path := range item.ChangedPaths {
					fmt.Fprintf(stdout, "    %s:%d changed %q\n", d.RelPath, item.Line, path)
				}
			}
		}
	}
	return 0
}

func runSearch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "optional scope filter (personal|work)")
	kind := fs.String("kind", "", "optional kind filter (project|task|checklist|config)")
	limit := fs.Int("limit", search.DefaultLimit, "max hits to return (1..100)")
	rebuild := fs.Bool("rebuild", false, "force rebuild of per-scope disposable search cache")
	jsonOut := fs.Bool("json", false, "output JSON")

	normalizedArgs := reorderSearchFlagArgs(args)
	if err := fs.Parse(normalizedArgs); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "error: search query is required")
		return 2
	}
	query := strings.Join(fs.Args(), " ")

	var scopes []project.Scope
	if s := strings.TrimSpace(*scopeStr); s != "" {
		sc := project.Scope(s)
		if !project.ValidScope(sc) {
			fmt.Fprintf(stderr, "error: invalid scope %q (must be personal or work)\n", s)
			return 2
		}
		scopes = []project.Scope{sc}
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	hSvc, err := handoff.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	bSvc, err := board.NewService(store, hSvc)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	sSvc, err := search.NewService(store, bSvc)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	resp, err := sSvc.Search(context.Background(), search.QueryOptions{
		Query:   query,
		Kind:    strings.TrimSpace(*kind),
		Limit:   *limit,
		Rebuild: *rebuild,
	}, scopes...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		if search.IsInvalidInput(err) {
			return 2
		}
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(resp)
		return 0
	}

	fmt.Fprintf(stdout, "search: query=%q matches=%d shown=%d truncated=%t\n",
		resp.Query, resp.TotalMatches, len(resp.Hits), resp.Truncated)
	for _, h := range resp.Hits {
		fmt.Fprintf(stdout, "  [%s] (%s/%s score=%d) %s — %s\n",
			h.Scope, h.Kind, h.MatchType, h.Score, h.Title, h.Subtitle)
	}
	return 0
}

func reorderSearchFlagArgs(args []string) []string {
	var flags []string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") && (name == "scope" || name == "kind" || name == "limit") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	if len(positional) > 0 && strings.HasPrefix(positional[0], "-") {
		flags = append(flags, "--")
	}
	return append(flags, positional...)
}

func runGC(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "target scope (personal|work)")
	apply := fs.Bool("apply", false, "apply deletions/pruning (default is dry-run)")
	maxAgeDays := fs.Int("max-age-days", gc.DefaultMaxAgeDays, "max age in days for restore previews")
	pruneSnapshots := fs.Bool("prune-snapshots", false, "run bounded git gc --prune=now on snapshots/configs.git")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	sc := project.Scope(strings.TrimSpace(*scopeStr))
	if !project.ValidScope(sc) {
		fmt.Fprintf(stderr, "error: --scope is required (personal or work)\n")
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	gcSvc, err := gc.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	rep, err := gcSvc.Run(context.Background(), gc.Options{
		Scope:          sc,
		Apply:          *apply,
		MaxAgeDays:     *maxAgeDays,
		PruneSnapshots: *pruneSnapshots,
	})
	if err != nil {
		if rep.DeletedCount > 0 || len(rep.Candidates) > 0 {
			printGCReport(stdout, rep, *jsonOut)
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		if errors.Is(err, project.ErrInvalidInput) {
			return 2
		}
		return 1
	}
	printGCReport(stdout, rep, *jsonOut)
	return 0
}

func printGCReport(stdout io.Writer, rep gc.Report, jsonOut bool) {
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(rep)
		return
	}
	mode := "dry-run"
	if !rep.DryRun {
		mode = "applied"
	}
	fmt.Fprintf(stdout, "gc (%s): scope=%s candidates=%d deleted=%d reclaimed_bytes=%d snapshots_pruned=%t\n",
		mode, rep.Scope, len(rep.Candidates), rep.DeletedCount, rep.ReclaimedBytes, rep.SnapshotsPruned)
	for _, c := range rep.Candidates {
		fmt.Fprintf(stdout, "  [%s] %s %s (%s, %d bytes)\n", c.Action, c.Target, c.RelPath, c.Reason, c.SizeBytes)
	}
}

func runStats(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "add-root":
			return runStatsAddRoot(args[1:], stdout, stderr)
		case "list-roots":
			return runStatsListRoots(args[1:], stdout, stderr)
		case "disable-root":
			return runStatsDisableRoot(args[1:], stdout, stderr)
		default:
			fmt.Fprintf(stderr, "unknown stats subcommand %q\n", args[0])
			return 2
		}
	}

	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "optional scope filter (personal|work)")
	days := fs.Int("days", analytics.DefaultDays, "lookback window in days (1..365)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *days < 1 || *days > analytics.MaxDays {
		fmt.Fprintf(stderr, "error: --days must be between 1 and %d\n", analytics.MaxDays)
		return 2
	}

	var scopes []project.Scope
	if s := strings.TrimSpace(*scopeStr); s != "" {
		sc := project.Scope(s)
		if !project.ValidScope(sc) {
			fmt.Fprintf(stderr, "error: invalid scope %q (must be personal or work)\n", s)
			return 2
		}
		scopes = []project.Scope{sc}
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := analytics.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	rep, err := svc.Summarize(analytics.QueryOptions{Days: *days}, scopes...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(rep)
		return 0
	}

	fmt.Fprintf(stdout, "stats (last %dd): roots=%d active=%d sessions=%d requests=%d input=%d output=%d cache_read=%d cache_write=%d\n",
		rep.Days, rep.Summary.RootCount, rep.Summary.ActiveRootCount, rep.Summary.Sessions, rep.Summary.Requests,
		rep.Summary.InputTokens, rep.Summary.OutputTokens, rep.Summary.CacheReadTokens, rep.Summary.CacheWriteTokens)
	for _, t := range rep.ByTool {
		fmt.Fprintf(stdout, "  tool=%s sessions=%d requests=%d input=%d output=%d models=%s\n",
			t.Tool, t.Sessions, t.Requests, t.InputTokens, t.OutputTokens, strings.Join(t.Models, ","))
	}
	for _, r := range rep.Roots {
		warn := ""
		if r.Warning != "" {
			warn = " warning=" + r.Warning
		}
		fmt.Fprintf(stdout, "  root=%s scope=%s tool=%s scanned=%d skipped=%d malformed=%d%s\n",
			r.RootID, r.Scope, r.Tool, r.FilesScanned, r.FilesSkipped, r.MalformedLines, warn)
	}
	return 0
}

func runStatsAddRoot(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stats add-root", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "scope (personal|work)")
	tool := fs.String("tool", "", "tool (claude-code|codex-cli|kiro-cli|agy-cli|generic-jsonl)")
	path := fs.String("path", "", "directory path containing usage logs")
	label := fs.String("label", "", "optional short label")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := analytics.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	root, err := svc.AddRoot(analytics.AddRootInput{
		Scope: project.Scope(strings.TrimSpace(*scopeStr)),
		Tool:  strings.TrimSpace(*tool),
		Path:  *path,
		Label: *label,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(root)
		return 0
	}
	fmt.Fprintf(stdout, "added %s (%s, %s)\n", root.ID, root.Scope, root.Tool)
	return 0
}

func runStatsListRoots(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stats list-roots", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "optional scope filter (personal|work)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	var scopes []project.Scope
	if s := strings.TrimSpace(*scopeStr); s != "" {
		sc := project.Scope(s)
		if !project.ValidScope(sc) {
			fmt.Fprintf(stderr, "error: invalid scope %q\n", s)
			return 2
		}
		scopes = []project.Scope{sc}
	}
	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := analytics.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	roots, err := svc.ListRoots(scopes...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"roots": roots})
		return 0
	}
	for _, r := range roots {
		state := "active"
		if r.Disabled {
			state = "disabled"
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Scope, r.Tool, state, r.ResolvedPath)
	}
	return 0
}

func runStatsDisableRoot(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stats disable-root", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "usage root id (use_...)")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	svc, err := analytics.NewService(store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	root, err := svc.DisableRoot(strings.TrimSpace(*id))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(root)
		return 0
	}
	fmt.Fprintf(stdout, "disabled %s (rev=%d)\n", root.ID, root.RegistrationRevision)
	return 0
}

func runMCP(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agw mcp serve --scope <personal|work>")
		return 2
	}
	switch args[0] {
	case "serve":
		return runMCPServe(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown mcp subcommand %q\n", args[0])
		return 2
	}
}

func runMCPServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeStr := fs.String("scope", "", "required pinned scope (personal|work)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}
	sc := project.Scope(strings.TrimSpace(*scopeStr))
	if !project.ValidScope(sc) {
		fmt.Fprintf(stderr, "error: --scope is required and must be personal or work\n")
		return 2
	}

	store, err := openStore()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	srv, err := mcp.NewServer(sc, version, store)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(sigCtx, os.Stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
