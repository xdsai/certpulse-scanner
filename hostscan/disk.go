package hostscan

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DefaultPaths are the places certificates usually live on a Linux server.
var DefaultPaths = []string{
	"/etc/letsencrypt/live",
	"/etc/ssl",
	"/etc/pki",
	"/etc/nginx",
	"/etc/apache2",
	"/etc/httpd",
	"/etc/haproxy",
	"/etc/caddy",
	"/var/lib/caddy",
	"/etc/postfix",
	"/etc/dovecot",
	"/etc/postgresql",
	"/etc/mysql",
	"/etc/kubernetes",
	"/var/lib/kubelet/pki",
	"/var/lib/rancher/k3s/server/tls",
	"/etc/certs",
	"/etc/acme",
	"/root/.acme.sh",
	"/opt",
	"/srv",
}

// configPaths hold service configuration that names certificate files, which is
// how certificates outside DefaultPaths are found.
var configPaths = []string{
	"/etc/nginx",
	"/etc/apache2",
	"/etc/httpd",
	"/etc/haproxy",
	"/etc/caddy",
	"/etc/postfix/main.cf",
	"/etc/dovecot",
}

// skipDirs hold trust stores, old copies and source trees: certificates that
// this server does not present to anyone.
var skipDirs = map[string]bool{
	"/etc/ssl/certs":             true,
	"/etc/pki/ca-trust":          true,
	"/etc/pki/rpm-gpg":           true,
	"/etc/letsencrypt/archive":   true,
	"/etc/letsencrypt/accounts":  true,
	"/usr/share/ca-certificates": true,
}

var skipNames = map[string]bool{
	"node_modules": true, ".git": true, "testdata": true, "tests": true, "test": true,
	"site-packages": true, "dist-packages": true, "vendor": true, "ca-certificates": true,
	"overlay2": true, "proc": true, "sys": true,
}

var certExts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".cert": true, ".der": true}

// trustBundles are well-known CA bundle file names.
var trustBundles = map[string]bool{
	"cacert.pem": true, "ca-bundle.crt": true, "ca-bundle.pem": true,
	"ca-certificates.crt": true, "tls-ca-bundle.pem": true, "ca-bundle.trust.crt": true,
}

const (
	maxCertFileSize   = 1 << 20
	maxConfigFileSize = 512 << 10
	maxDepth          = 9
	maxFilesOpened    = 5000
	maxDirEntries     = 200000
)

// DiskCert is a certificate file found on this machine.
type DiskCert struct {
	Path    string
	ModTime time.Time
	Cert    *x509.Certificate
}

// isKeyFile reports whether a file name looks like a private key. Those are
// never opened.
func isKeyFile(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".key") || strings.Contains(name, "privkey") ||
		strings.Contains(name, "private") || strings.HasSuffix(name, "-key.pem") ||
		strings.HasSuffix(name, "_key.pem") || strings.HasSuffix(name, ".key.pem") || name == "key.pem"
}

func isCertFile(name string) bool {
	return certExts[strings.ToLower(filepath.Ext(name))] && !isKeyFile(name) && !trustBundles[strings.ToLower(name)]
}

// findDiskCerts walks the given roots and returns the leaf certificate of each
// file. A file's first certificate is the one a server presents; the rest is
// its chain.
func findDiskCerts(roots []string, warn func(string)) []DiskCert {
	seen := map[string]bool{}
	var found []DiskCert
	opened, entries := 0, 0
	denied := 0

	add := func(path string) {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			if os.IsPermission(err) {
				denied++
			}
			return
		}
		// A link can have a harmless name and point at a key or a CA bundle, as
		// Alpine's /etc/ssl/cert.pem does.
		if base := filepath.Base(real); isKeyFile(base) || trustBundles[strings.ToLower(base)] {
			return
		}
		// Keep the path the admin configured (live/x/fullchain.pem), not the
		// one it links to, but read each path once.
		if seen[path] || opened >= maxFilesOpened {
			return
		}
		seen[path] = true
		opened++
		cert, modTime, err := readLeaf(real)
		if err != nil {
			if os.IsPermission(err) {
				denied++
			}
			return
		}
		if cert == nil || !relevant(cert) {
			return
		}
		found = append(found, DiskCert{Path: path, ModTime: modTime, Cert: cert})
	}

	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			if os.IsPermission(err) {
				denied++
			}
			continue
		}
		if !info.IsDir() {
			add(root)
			continue
		}
		base := strings.Count(filepath.Clean(root), string(filepath.Separator))
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsPermission(err) {
					denied++
				}
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if entries++; entries > maxDirEntries {
				return fs.SkipAll
			}
			if d.IsDir() {
				depth := strings.Count(path, string(filepath.Separator)) - base
				if path != root && (skipDirs[path] || skipNames[d.Name()] || depth > maxDepth) {
					return fs.SkipDir
				}
				return nil
			}
			if isCertFile(d.Name()) {
				add(path)
			}
			return nil
		})
	}

	if denied > 0 {
		warn("some certificate folders could not be read; run as root to include them")
	}
	if opened >= maxFilesOpened || entries > maxDirEntries {
		warn("stopped looking for files early because there are very many; use --path to point at the right folders")
	}
	return dedupe(found)
}

// relevant filters out CA certificates that are only part of a chain. A
// self-signed CA is kept: when a private root expires, everything under it
// breaks.
func relevant(c *x509.Certificate) bool {
	if !c.IsCA {
		return true
	}
	return bytes.Equal(c.RawIssuer, c.RawSubject)
}

// readLeaf returns the first certificate in a PEM or DER file. Private key
// blocks in combined files are skipped without being decoded into anything we
// keep.
func readLeaf(path string) (*x509.Certificate, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxCertFileSize {
		return nil, time.Time{}, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCertFileSize))
	if err != nil {
		return nil, time.Time{}, err
	}

	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, time.Time{}, nil
		}
		return cert, info.ModTime(), nil
	}
	if cert, err := x509.ParseCertificate(data); err == nil {
		return cert, info.ModTime(), nil
	}
	return nil, time.Time{}, nil
}

// dedupe keeps one path per certificate and folder: certbot writes the same
// leaf to cert.pem and fullchain.pem. The full chain is what servers are
// pointed at, so that name wins.
func dedupe(in []DiskCert) []DiskCert {
	type key struct{ dir, fp string }
	best := map[key]int{}
	var out []DiskCert
	for _, d := range in {
		k := key{filepath.Dir(d.Path), Fingerprint(d.Cert)}
		if i, ok := best[k]; ok {
			if strings.Contains(filepath.Base(d.Path), "fullchain") {
				out[i] = d
			}
			continue
		}
		best[k] = len(out)
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

var configCertPath = regexp.MustCompile(`/[A-Za-z0-9_@%+=:,./-]+\.(?:pem|crt|cer|cert)\b`)

// pathsFromConfig returns certificate files named in web and mail server
// configuration.
func pathsFromConfig(roots []string) []string {
	seen := map[string]bool{}
	var out []string
	files := 0
	scan := func(path string) {
		// As in findDiskCerts, a link can hide what it points at.
		if real, err := filepath.EvalSymlinks(path); err != nil || isKeyFile(filepath.Base(real)) {
			return
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxConfigFileSize || files > 2000 {
			return
		}
		files++
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), maxConfigFileSize)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") {
				continue
			}
			for _, m := range configCertPath.FindAllString(line, -1) {
				if !seen[m] && isCertFile(filepath.Base(m)) {
					seen[m] = true
					out = append(out, m)
				}
			}
		}
	}
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			scan(root)
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			if d.IsDir() || certExts[ext] || isKeyFile(d.Name()) {
				return nil
			}
			scan(path)
			return nil
		})
	}
	sort.Strings(out)
	return out
}
