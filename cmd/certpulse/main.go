// Command certpulse finds the TLS certificates on a server and shows which
// services still present an old one. It works without an account; with a key it
// reports to certpulse.dev, which sends the alerts.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"github.com/xdsai/certpulse-scanner/hostscan"
)

// version is set by scripts/build.sh. With "go install" it's the module's.
var version string

func init() {
	if version != "" {
		return
	}
	version = "dev"
	if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") {
		version = strings.TrimPrefix(info.Main.Version, "v")
	}
}

const usage = `certpulse finds the TLS certificates on this server and compares the files on
disk with what each service actually presents.

Usage:
  certpulse scan [options]             check this server once and print a report
  certpulse install --key KEY [options]  keep checking and send alerts (needs root)
  certpulse uninstall                  stop and remove the background check
  certpulse version

Options:
  --path PATH         also search this file or folder (repeatable)
  --target HOST:PORT  also check this address, for example ldap.corp:636 (repeatable)
  --network auto      also check every machine on the networks this server is in.
                      Give a private range such as 10.0.0.0/24 for others (repeatable)
  --ports LIST        ports to try with --network, for example 443,9443 (default:
                      16 that commonly use TLS)
  --name HOST         also ask local services for this name (repeatable)

Scan only:
  --only-given        search only what --path, --target and --network name
  --json              print the report as JSON
  --fail              exit with status 2 when there are problems

certpulse only reads. It skips files that look like private keys and changes
nothing. A scan sends nothing to CertPulse. After "install", certificate details, file
paths, addresses and process names are sent once an hour. Private keys never are.
`

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// targetFlags are shared by scan and install.
type targetFlags struct {
	paths, targets, networks, names listFlag
	ports                           string
}

func (t *targetFlags) register(fs *flag.FlagSet) {
	fs.Var(&t.paths, "path", "")
	fs.Var(&t.targets, "target", "")
	fs.Var(&t.networks, "network", "")
	fs.Var(&t.names, "name", "")
	fs.StringVar(&t.ports, "ports", "", "")
}

func parsePorts(s string) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	var out []int
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("--ports: %q is not a port number", f)
		}
		out = append(out, n)
	}
	return out, nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	}
	var err error
	switch args[0] {
	case "scan":
		var problems bool
		problems, err = runScan(ctx, args[1:], stdout)
		if err == nil && problems {
			return 2
		}
	case "install":
		err = runInstall(ctx, args[1:], stdout)
	case "uninstall":
		err = runUninstall(stdout)
	case "agent": // started by the service that install sets up
		err = runAgent(ctx, stderr)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintln(stdout, "certpulse", version)
	case "help", "--help", "-h":
		_, _ = fmt.Fprint(stdout, usage)
	default:
		err = fmt.Errorf("unknown command %q; try: certpulse help", args[0])
	}
	if errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "certpulse:", err)
		return 1
	}
	return 0
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func runScan(ctx context.Context, args []string, stdout io.Writer) (failed bool, err error) {
	var t targetFlags
	fs := newFlagSet("scan")
	t.register(fs)
	only := fs.Bool("only-given", false, "")
	asJSON := fs.Bool("json", false, "")
	fail := fs.Bool("fail", false, "")
	if err := parseFlags(fs, args); err != nil {
		return false, err
	}
	ports, err := parsePorts(t.ports)
	if err != nil {
		return false, err
	}
	if len(t.networks) > 0 {
		_, _ = fmt.Fprintln(os.Stderr, "Checking the network. A /24 takes about 20 seconds, larger ranges longer.")
	}
	rep, err := hostscan.Run(ctx, hostscan.Options{
		Paths: t.paths, Targets: t.targets, Networks: t.networks, Names: t.names,
		NetworkPorts: ports, OnlyPaths: *only, SkipLocal: *only,
	})
	if err != nil {
		return false, err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(rep)
	} else {
		err = rep.WriteText(stdout)
	}
	return *fail && rep.Problems()+len(rep.Unreachable) > 0, err
}
