package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/xdsai/certpulse-scanner/hostscan"
)

const (
	defaultAPI     = "https://api.certpulse.dev"
	configPath     = "/etc/certpulse/agent.json"
	unitPath       = "/etc/systemd/system/certpulse.service"
	reportInterval = time.Hour
	retryInterval  = 5 * time.Minute
)

// agentConfig is stored readable by root only, because it holds the key.
type agentConfig struct {
	Key      string   `json:"key"`
	API      string   `json:"api"`
	Paths    []string `json:"paths,omitempty"`
	Targets  []string `json:"targets,omitempty"`
	Networks []string `json:"networks,omitempty"`
	Ports    []int    `json:"ports,omitempty"`
	Names    []string `json:"names,omitempty"`
}

func (c *agentConfig) options() hostscan.Options {
	return hostscan.Options{Paths: c.Paths, Targets: c.Targets, Networks: c.Networks, NetworkPorts: c.Ports, Names: c.Names}
}

// The capabilities let root's file checks be bypassed for reading and process
// names be looked up. Everything else is taken away, so the service can't
// change the system even if it wanted to.
const unit = `[Unit]
Description=CertPulse certificate check
Documentation=https://certpulse.dev/docs
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s agent
Restart=always
RestartSec=30
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
MemoryDenyWriteExecute=yes
LockPersonality=yes
SystemCallArchitectures=native
MemoryMax=256M
Nice=10

[Install]
WantedBy=multi-user.target
`

func runInstall(ctx context.Context, args []string, stdout io.Writer) error {
	var t targetFlags
	fs := newFlagSet("install")
	t.register(fs)
	key := fs.String("key", os.Getenv("CERTPULSE_KEY"), "")
	api := fs.String("api", defaultAPI, "")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *key == "" {
		return errors.New("--key is required; create one at https://certpulse.dev/servers")
	}
	ports, err := parsePorts(t.ports)
	if err != nil {
		return err
	}
	cfg := &agentConfig{Key: *key, API: strings.TrimRight(*api, "/"), Paths: t.paths, Targets: t.targets, Networks: t.networks, Ports: ports, Names: t.names}
	if err := checkAPI(cfg.API); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("install needs root; run it with sudo")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("install needs systemd; without it, run \"certpulse scan --fail\" from cron")
	}

	// Report once now, so a wrong key or a blocked connection shows up here
	// and not in a log nobody reads.
	rep, err := hostscan.Run(ctx, cfg.options())
	if err != nil {
		return err
	}
	if err := send(ctx, cfg, rep); err != nil {
		return err
	}

	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if strings.ContainsAny(self, " \t%\"'\\") {
		return fmt.Errorf("move certpulse to a path without spaces or quotes first (it is at %s)", self)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}
	if err := writeFile(configPath, data, 0o600); err != nil {
		return err
	}
	if err := writeFile(unitPath, []byte(fmt.Sprintf(unit, self)), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "certpulse"}, {"restart", "certpulse"}} {
		if out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
	}
	_, err = fmt.Fprintf(stdout, "First report sent: %s.\nChecking every hour from now on. See https://certpulse.dev/servers\n", rep.Summary())
	return err
}

// writeFile replaces path in one step and never leaves the key readable to
// others, not even briefly.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".certpulse-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func runUninstall(stdout io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root; run it with sudo")
	}
	_ = exec.Command("systemctl", "disable", "--now", "certpulse").Run()
	for _, p := range []string{unitPath, configPath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_, err := fmt.Fprintln(stdout, "Stopped and removed. Remove the server at https://certpulse.dev/servers too, or you'll be told it went quiet.")
	return err
}

func runAgent(ctx context.Context, stderr io.Writer) error {
	logger := log.New(stderr, "", 0) // journald adds the time
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("reading config: %w; run \"certpulse install\" first", err)
	}
	var cfg agentConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("reading %s: %w", configPath, err)
	}
	if err := checkAPI(cfg.API); err != nil {
		return err
	}
	for {
		wait := reportInterval
		rep, err := hostscan.Run(ctx, cfg.options())
		if err == nil {
			err = send(ctx, &cfg, rep)
		}
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil:
			logger.Printf("report failed: %v", err)
			wait = retryInterval
		default:
			logger.Printf("reported %s", rep.Summary())
		}
		// Spread servers out so they don't all report in the same second.
		wait += time.Duration(rand.Int64N(int64(wait / 10)))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// checkAPI refuses to send the key over an unencrypted connection.
func checkAPI(api string) error {
	u, err := url.Parse(api)
	if err != nil || u.Host == "" {
		return fmt.Errorf("--api %q is not a URL", api)
	}
	if u.Scheme != "https" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" {
		return errors.New("--api must start with https://")
	}
	return nil
}

type reportRequest struct {
	MachineID string           `json:"machine_id"`
	Version   string           `json:"version"`
	Report    *hostscan.Report `json:"report"`
}

func send(ctx context.Context, cfg *agentConfig, rep *hostscan.Report) error {
	body, err := json.Marshal(reportRequest{MachineID: machineID(rep.Hostname), Version: version, Report: rep})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.API+"/api/v1/agent/report", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "certpulse/"+version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("reaching %s: %w", cfg.API, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	var e struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
	if e.Error == "" {
		e.Error = resp.Status
	}
	return fmt.Errorf("CertPulse refused the report: %s", e.Error)
}

// machineID identifies this server across host name changes. systemd asks that
// /etc/machine-id not be sent anywhere as is, so it's hashed.
func machineID(hostname string) string {
	id, err := os.ReadFile("/etc/machine-id")
	if err != nil || len(bytes.TrimSpace(id)) == 0 {
		id = []byte("host:" + hostname)
	}
	sum := sha256.Sum256(append([]byte("certpulse:"), bytes.TrimSpace(id)...))
	return hex.EncodeToString(sum[:16])
}
