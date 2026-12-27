// Package hostscan finds the TLS certificates on a machine and compares the
// ones on disk with the ones its services actually present.
//
// It only reads. It doesn't open files that look like private keys, changes
// nothing, and connects only to the services it checks, to see the certificate
// they present.
package hostscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	probeConcurrency = 24
	probeTimeout     = 4 * time.Second

	// A sweep first only connects, to many addresses at once: most have
	// nothing on them, and those are what takes the time.
	sweepConcurrency = 256
	sweepTimeout     = time.Second

	maxNames        = 100
	maxNetworkHosts = 4096

	// renewalGrace is how long a renewed file may be on disk before a service
	// still holding the old certificate counts as a problem. Deploy hooks
	// usually run within seconds.
	renewalGrace = 10 * time.Minute
)

// DefaultNetworkPorts are checked on each address of a --network range: web
// and admin interfaces, LDAP, mail, databases, message brokers, WinRM,
// Kubernetes, Proxmox and Vault.
var DefaultNetworkPorts = []int{443, 465, 636, 993, 995, 3269, 5432, 5671, 5986, 6443, 8006, 8200, 8443, 8883, 9443, 10443}

// Options configures a scan.
type Options struct {
	Paths        []string // extra files or folders to search
	OnlyPaths    bool     // search only Paths
	Names        []string // extra host names to ask local services for
	Targets      []string // host or host:port, elsewhere on the network
	Networks     []string // CIDR ranges, or AutoNetwork
	NetworkPorts []int
	SkipLocal    bool // don't look at local ports
	Now          time.Time
	procRoot     string
}

// Certificate describes one certificate. It never includes key material.
type Certificate struct {
	Fingerprint        string    `json:"fingerprint"`
	CommonName         string    `json:"common_name,omitempty"`
	Names              []string  `json:"names,omitempty"`
	Serial             string    `json:"serial"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	IssuerCN           string    `json:"issuer_cn,omitempty"`
	IssuerOrg          string    `json:"issuer_org,omitempty"`
	SelfSigned         bool      `json:"self_signed"`
	IsCA               bool      `json:"is_ca"`
	KeyAlgorithm       string    `json:"key_algorithm"`
	KeySize            int       `json:"key_size,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
}

// File is a certificate file on disk.
type File struct {
	Path        string    `json:"path"`
	Fingerprint string    `json:"fingerprint"`
	ModifiedAt  time.Time `json:"modified_at"`
}

// Service is a certificate presented by something listening on a port.
type Service struct {
	Address     string `json:"address"`
	Name        string `json:"name,omitempty"` // SNI that produced this certificate
	Process     string `json:"process,omitempty"`
	PID         int    `json:"pid,omitempty"`
	Remote      bool   `json:"remote,omitempty"`
	Fingerprint string `json:"fingerprint"`
	// Newer is set when a newer certificate for the same names is on disk.
	Newer *Newer `json:"newer,omitempty"`
}

// Newer points at the certificate a service should be presenting.
type Newer struct {
	Fingerprint string    `json:"fingerprint"`
	Path        string    `json:"path"`
	Since       time.Time `json:"since"`
	// OldPath is the file still holding the certificate being served. Empty
	// means the file was replaced and the service just hasn't reloaded.
	OldPath string `json:"old_path,omitempty"`
}

// Report is the result of a scan.
type Report struct {
	Hostname     string        `json:"hostname"`
	ScannedAt    time.Time     `json:"scanned_at"`
	Certificates []Certificate `json:"certificates"`
	Files        []File        `json:"files"`
	Services     []Service     `json:"services"`
	Unreachable  []string      `json:"unreachable,omitempty"`
	Warnings     []string      `json:"warnings,omitempty"`
}

// Lookup returns the certificate with the given fingerprint.
func (r *Report) Lookup(fingerprint string) *Certificate {
	for i := range r.Certificates {
		if r.Certificates[i].Fingerprint == fingerprint {
			return &r.Certificates[i]
		}
	}
	return nil
}

type probeJob struct {
	addr    string
	name    string
	process string
	pid     int
	remote  bool
	listed  bool // given explicitly with --target
	swept   bool // one of many in a range; most don't exist
	timeout time.Duration
}

type served struct {
	job  probeJob
	cert *x509.Certificate
}

// Run scans this machine and any targets given in opts.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.procRoot == "" {
		opts.procRoot = "/proc"
	}
	rep := &Report{ScannedAt: opts.Now.UTC().Truncate(time.Second)}
	rep.Hostname, _ = os.Hostname()
	warn := func(s string) { rep.Warnings = append(rep.Warnings, s) }

	roots := append([]string{}, opts.Paths...)
	if !opts.OnlyPaths {
		roots = append(roots, DefaultPaths...)
		roots = append(roots, pathsFromConfig(configPaths)...)
	}
	disk := findDiskCerts(roots, warn)

	// Problems with what was asked for are errors. Everything else is
	// best-effort.
	remote, err := remoteJobs(opts, warn)
	if err != nil {
		return nil, err
	}

	var jobs []probeJob
	if !opts.SkipLocal {
		listeners, err := findListeners(opts.procRoot)
		if err != nil {
			warn("could not list local ports: " + err.Error())
		}
		unknown := false
		names := append(cleanNames(opts.Names), namesOnDisk(disk)...)
		if len(names) > maxNames {
			names = names[:maxNames]
			warn(fmt.Sprintf("more than %d host names on disk; only the first %d were tried", maxNames, maxNames))
		}
		// One probe without a name first. Ports that don't speak TLS drop out
		// here, so they aren't asked again for every name.
		var first []probeJob
		for _, l := range listeners {
			if l.PID == 0 {
				unknown = true
			}
			first = append(first, probeJob{addr: l.Addr.String(), process: l.Process, pid: l.PID, timeout: probeTimeout})
		}
		if unknown && os.Geteuid() != 0 {
			warn("some processes could not be identified; run as root to see their names")
		}
		speaksTLS := runProbes(ctx, first, names)
		for _, s := range speaksTLS {
			jobs = append(jobs, s.job)
		}
		rep.addServed(speaksTLS)
		var named []probeJob
		for _, j := range jobs {
			for _, n := range names {
				if n != j.name {
					k := j
					k.name = n
					named = append(named, k)
				}
			}
		}
		rep.addServed(runProbes(ctx, named, nil))
	}

	remote = dropClosed(ctx, remote)
	found := runProbes(ctx, remote, nil)
	rep.addServed(found)
	answered := map[string]bool{}
	for _, s := range found {
		answered[s.job.addr] = true
	}
	for _, j := range remote {
		if j.listed && !answered[j.addr] {
			rep.Unreachable = append(rep.Unreachable, j.addr)
		}
	}

	for _, d := range disk {
		rep.addCert(d.Cert)
		rep.Files = append(rep.Files, File{Path: d.Path, Fingerprint: Fingerprint(d.Cert), ModifiedAt: d.ModTime.UTC().Truncate(time.Second)})
	}
	rep.markStale(disk, opts.Now)
	sort.SliceStable(rep.Services, func(i, j int) bool {
		a, b := rep.Services[i], rep.Services[j]
		if a.Remote != b.Remote {
			return !a.Remote
		}
		return a.Address+a.Name < b.Address+b.Name
	})
	return rep, ctx.Err()
}

// runProbes runs jobs concurrently and returns the ones that produced a
// certificate, in job order. A port that refuses a handshake without a name
// (some servers insist on SNI) is retried with fallback names.
func runProbes(ctx context.Context, jobs []probeJob, fallback []string) []served {
	results := make([]*served, len(jobs))
	sem := make(chan struct{}, probeConcurrency)
	var wg sync.WaitGroup
	for i, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			cert, err := probe(ctx, j.addr, j.name, j.timeout)
			if err != nil && isTLSAlert(err) {
				for _, n := range fallback {
					if cert, err = probe(ctx, j.addr, n, j.timeout); err == nil {
						j.name = n
						break
					}
				}
			}
			if err == nil && cert != nil {
				results[i] = &served{job: j, cert: cert}
			}
		}()
	}
	wg.Wait()
	var out []served
	for _, r := range results {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

// dropClosed removes the addresses of a range that don't accept a connection.
func dropClosed(ctx context.Context, jobs []probeJob) []probeJob {
	open := make([]bool, len(jobs))
	sem := make(chan struct{}, sweepConcurrency)
	var wg sync.WaitGroup
	for i, j := range jobs {
		if !j.swept {
			open[i] = true
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			d := net.Dialer{Timeout: sweepTimeout}
			if conn, err := d.DialContext(ctx, "tcp", j.addr); err == nil {
				_ = conn.Close()
				open[i] = true
			}
		}()
	}
	wg.Wait()
	var out []probeJob
	for i, j := range jobs {
		if open[i] {
			out = append(out, j)
		}
	}
	return out
}

// isTLSAlert reports whether the other side answered in TLS but refused, as
// opposed to not speaking TLS at all.
func isTLSAlert(err error) bool {
	return strings.Contains(err.Error(), "remote error: tls:")
}

func remoteJobs(opts Options, warn func(string)) ([]probeJob, error) {
	var jobs []probeJob
	for _, t := range opts.Targets {
		host, port, err := net.SplitHostPort(t)
		if err != nil {
			host, port = strings.Trim(t, "[]"), "443"
		}
		if host == "" || port == "" {
			return nil, fmt.Errorf("target %q: want host or host:port", t)
		}
		name := host
		if _, err := netip.ParseAddr(host); err == nil {
			name = ""
		}
		jobs = append(jobs, probeJob{addr: net.JoinHostPort(host, port), name: name, remote: true, listed: true, timeout: probeTimeout})
	}
	ports := opts.NetworkPorts
	if len(ports) == 0 {
		ports = DefaultNetworkPorts
	}
	own := map[netip.Addr]bool{}
	var networks []string
	for _, n := range opts.Networks {
		if n != AutoNetwork {
			networks = append(networks, n)
			continue
		}
		ifaces, err := listInterfaces()
		if err != nil {
			return nil, fmt.Errorf("listing network interfaces: %w", err)
		}
		found := attachedNetworks(ifaces, warn)
		if len(found) == 0 {
			return nil, errors.New("no private network found on this machine; give the range, for example --network 10.0.0.0/24")
		}
		networks = append(networks, found...)
		if !opts.SkipLocal {
			// This machine's services are already listed, with their process.
			for _, i := range ifaces {
				own[i.addr.Addr()] = true
			}
		}
	}
	hosts := 0
	seen := map[netip.Addr]bool{}
	for _, n := range networks {
		p, err := netip.ParsePrefix(n)
		if err != nil {
			return nil, fmt.Errorf("network %q: want a range like 10.0.0.0/24", n)
		}
		p = p.Masked()
		// Scanning is for networks you run. Public ranges are almost
		// certainly a typo.
		if !p.Addr().IsPrivate() && !p.Addr().IsLoopback() {
			return nil, fmt.Errorf("network %q is not a private range; use --target for single public hosts", n)
		}
		for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
			if own[a] || seen[a] {
				continue
			}
			seen[a] = true
			if hosts++; hosts > maxNetworkHosts {
				return nil, fmt.Errorf("more than %d addresses; split the range into smaller scans", maxNetworkHosts)
			}
			for _, port := range ports {
				jobs = append(jobs, probeJob{addr: netip.AddrPortFrom(a, uint16(port)).String(), remote: true, swept: true, timeout: probeTimeout})
			}
		}
	}
	return jobs, nil
}

func (r *Report) addCert(c *x509.Certificate) string {
	fp := Fingerprint(c)
	if r.Lookup(fp) == nil {
		r.Certificates = append(r.Certificates, describe(c))
	}
	return fp
}

// addServed records served certificates, one entry per address and
// certificate. Asking a server for a name it doesn't host returns its default
// certificate again, which says nothing new.
func (r *Report) addServed(in []served) {
	for _, s := range in {
		fp := r.addCert(s.cert)
		covers := s.job.name != "" && s.cert.VerifyHostname(s.job.name) == nil
		merged := false
		for i := range r.Services {
			e := &r.Services[i]
			if e.Address == s.job.addr && e.Fingerprint == fp {
				if e.Name == "" && covers {
					e.Name = s.job.name
				}
				merged = true
				break
			}
		}
		if merged {
			continue
		}
		svc := Service{Address: s.job.addr, Process: s.job.process, PID: s.job.pid, Remote: s.job.remote, Fingerprint: fp}
		if covers {
			svc.Name = s.job.name
		}
		r.Services = append(r.Services, svc)
	}
}

// markStale finds services presenting a certificate that has a newer
// replacement on disk.
func (r *Report) markStale(disk []DiskCert, now time.Time) {
	onDisk := map[string]string{}
	for _, d := range disk {
		onDisk[Fingerprint(d.Cert)] = d.Path
	}
	for i := range r.Services {
		s := &r.Services[i]
		cur := r.Lookup(s.Fingerprint)
		oldPath := onDisk[s.Fingerprint]
		var best *DiskCert
		for j := range disk {
			d := &disk[j]
			if replaces(d, cur, oldPath != "" || s.Remote, now) && (best == nil || d.Cert.NotBefore.After(best.Cert.NotBefore)) {
				best = d
			}
		}
		if best != nil {
			s.Newer = &Newer{
				Fingerprint: Fingerprint(best.Cert),
				Path:        best.Path,
				Since:       best.ModTime.UTC().Truncate(time.Second),
				OldPath:     oldPath,
			}
		}
	}
}

// replaces reports whether the certificate in d is a renewal of cur. It has to
// be strict: a false alarm here costs more trust than a miss.
//
// separate is true when the served certificate also exists as its own file, or
// is served by another machine. The two could then be unrelated certificates
// for the same name, so the issuer has to match as well.
func replaces(d *DiskCert, cur *Certificate, separate bool, now time.Time) bool {
	c := d.Cert
	switch {
	case cur == nil || Fingerprint(c) == cur.Fingerprint,
		c.IsCA || cur.IsCA,
		!c.NotBefore.After(cur.NotBefore) || !c.NotAfter.After(cur.NotAfter),
		now.Before(c.NotBefore) || now.After(c.NotAfter),
		now.Sub(d.ModTime) < renewalGrace:
		return false
	}
	names := certNames(c)
	if len(names) == 0 || !equal(names, cur.Names) || onlyGeneric(names) {
		return false
	}
	// A server can hold an RSA and an ECDSA certificate for one name and
	// present whichever the client prefers. Those don't replace each other.
	if alg, _ := keyInfo(c); alg != cur.KeyAlgorithm {
		return false
	}
	if separate {
		if cur.SelfSigned {
			return false
		}
		return issuerKey(describe(c)) == issuerKey(*cur)
	}
	return true
}

// issuerKey identifies a CA. Public CAs rotate intermediates (R10, R11), so the
// organization is used where there is one.
func issuerKey(c Certificate) string {
	if c.IssuerOrg != "" {
		return "o=" + c.IssuerOrg
	}
	return "cn=" + c.IssuerCN
}

func onlyGeneric(names []string) bool {
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil && ip.IsLoopback() {
			continue
		}
		if n != "localhost" && !strings.HasPrefix(n, "localhost.") {
			return false
		}
	}
	return true
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// certNames returns the names a certificate is valid for, sorted.
func certNames(c *x509.Certificate) []string {
	set := map[string]bool{}
	for _, n := range c.DNSNames {
		set[printable(strings.ToLower(n))] = true
	}
	for _, ip := range c.IPAddresses {
		set[ip.String()] = true
	}
	if len(set) == 0 && c.Subject.CommonName != "" {
		set[printable(strings.ToLower(c.Subject.CommonName))] = true
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// namesOnDisk returns host names worth asking local services for.
func namesOnDisk(disk []DiskCert) []string {
	var all []string
	for _, d := range disk {
		if !d.Cert.IsCA {
			all = append(all, d.Cert.DNSNames...)
		}
	}
	return cleanNames(all)
}

func cleanNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range in {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if strings.HasPrefix(n, "*.") {
			n = "www" + n[1:]
		}
		if n == "" || strings.ContainsAny(n, "* /") || seen[n] || net.ParseIP(n) != nil {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// Fingerprint returns the SHA-256 fingerprint in the colon-separated form
// CertPulse uses everywhere.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(sum))
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func describe(c *x509.Certificate) Certificate {
	alg, size := keyInfo(c)
	d := Certificate{
		Fingerprint:        Fingerprint(c),
		CommonName:         printable(c.Subject.CommonName),
		Names:              certNames(c),
		Serial:             fmt.Sprintf("%X", c.SerialNumber),
		NotBefore:          c.NotBefore.UTC(),
		NotAfter:           c.NotAfter.UTC(),
		IssuerCN:           printable(c.Issuer.CommonName),
		SelfSigned:         string(c.RawIssuer) == string(c.RawSubject),
		IsCA:               c.IsCA,
		KeyAlgorithm:       alg,
		KeySize:            size,
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
	}
	if len(c.Issuer.Organization) > 0 {
		d.IssuerOrg = printable(c.Issuer.Organization[0])
	}
	return d
}

// printable drops control characters and caps the length. Names come from
// certificates other machines present and end up in terminals and emails.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return "unknown", 0
	}
}
