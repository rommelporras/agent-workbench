package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/agent-workbench/agent-workbench/internal/security"
	"github.com/agent-workbench/agent-workbench/internal/server"
)

var version = "0.1.0-m0"

func main() {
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
	fmt.Fprintln(w, "Agent Workbench (agw) — Milestone 0")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  agw serve [--port 47821]   Start the local loopback web UI and API")
	fmt.Fprintln(w, "  agw doctor [--port 47821]  Verify Milestone 0 configuration and environment")
	fmt.Fprintln(w, "  agw version                Print version information")
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", security.DefaultPort, "loopback port to bind (127.0.0.1:<port>)")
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

	ln, err := net.Listen("tcp", auth.ListenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "failed to bind %s: %v\n", auth.ListenAddr, err)
		fmt.Fprintf(stderr, "hint: another process may own port %d; retry with `agw serve --port <other-port>`\n", auth.Port)
		return 1
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv, err := server.New(auth, version, nil, logger)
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

	fmt.Fprintf(stdout, "agw doctor (Milestone 0 — isolated)\n")
	fmt.Fprintf(stdout, "  version          : %s\n", version)
	fmt.Fprintf(stdout, "  go runtime       : %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(stdout, "  listen_addr      : %s\n", auth.ListenAddr)
	fmt.Fprintf(stdout, "  canonical_origin : %s\n", auth.CanonicalOrigin)
	fmt.Fprintf(stdout, "  isolation        : active (no real repos or native configs accessed)\n")
	return 0
}
