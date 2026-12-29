package hostscan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type certOpts struct {
	names     []string
	issuerOrg string // empty: self-signed
	from, to  time.Duration
	rsa       bool
	ca        bool
}

var day = 24 * time.Hour

func makeCert(t *testing.T, o certOpts) tls.Certificate {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, DNSNames: o.names,
		NotBefore: time.Now().Add(o.from), NotAfter: time.Now().Add(o.to),
		IsCA: o.ca, BasicConstraintsValid: true,
	}
	if len(o.names) > 0 {
		tmpl.Subject = pkix.Name{CommonName: o.names[0]}
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var key any = ecKey
	var pub any = &ecKey.PublicKey
	if o.rsa {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		key, pub = k, &k.PublicKey
	}
	parent, signer := tmpl, key
	if o.issuerOrg != "" {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		parent = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA " + serial.String(), Organization: []string{o.issuerOrg}}, IsCA: true, BasicConstraintsValid: true}
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// write stores a certificate as PEM, modified an hour ago so it is past the
// grace period.
func write(t *testing.T, path string, c tls.Certificate) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

func serve(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

const acme = "Let's Encrypt"

var (
	oldCert = certOpts{names: []string{"shop.example.com"}, issuerOrg: acme, from: -83 * day, to: 7*day + time.Hour}
	newCert = certOpts{names: []string{"shop.example.com"}, issuerOrg: acme, from: -2 * day, to: 88*day + time.Hour}
)

func with(o certOpts, f func(*certOpts)) certOpts { f(&o); return o }

func TestReplaces(t *testing.T) {
	now := time.Now()
	hourAgo := now.Add(-time.Hour)
	for _, tc := range []struct {
		name     string
		cur, new certOpts
		modified time.Time
		separate bool
		want     bool
	}{
		{"renewed, not reloaded", oldCert, newCert, hourAgo, false, true},
		{"renewed, service uses an old copy", oldCert, newCert, hourAgo, true, true},
		{"renewed a minute ago", oldCert, newCert, now.Add(-time.Minute), false, false},
		{"file is older than what is served", newCert, oldCert, hourAgo, false, false},
		{"different names", oldCert, with(newCert, func(o *certOpts) { o.names = []string{"shop.example.com", "www.example.com"} }), hourAgo, false, false},
		{"RSA next to ECDSA", oldCert, with(newCert, func(o *certOpts) { o.rsa = true }), hourAgo, false, false},
		{"separate file from another CA", oldCert, with(newCert, func(o *certOpts) { o.issuerOrg = "Corp CA" }), hourAgo, true, false},
		{"switched CA, not reloaded", oldCert, with(newCert, func(o *certOpts) { o.issuerOrg = "Corp CA" }), hourAgo, false, true},
		{"separate self-signed certificates", with(oldCert, func(o *certOpts) { o.issuerOrg = "" }), with(newCert, func(o *certOpts) { o.issuerOrg = "" }), hourAgo, true, false},
		{"localhost certificates", with(oldCert, func(o *certOpts) { o.names = []string{"localhost"} }), with(newCert, func(o *certOpts) { o.names = []string{"localhost"} }), hourAgo, false, false},
		{"new file already expired", oldCert, with(newCert, func(o *certOpts) { o.to = -day }), hourAgo, false, false},
		{"new file not valid yet", oldCert, with(newCert, func(o *certOpts) { o.from = day }), hourAgo, false, false},
		{"CA certificate", oldCert, with(newCert, func(o *certOpts) { o.ca = true }), hourAgo, false, false},
	} {
		cur := describe(makeCert(t, tc.cur).Leaf)
		d := &DiskCert{Path: "/x.pem", ModTime: tc.modified, Cert: makeCert(t, tc.new).Leaf}
		if got := replaces(d, &cur, tc.separate, now); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// scan runs against a fake /proc, so only the given listeners are looked at.
func scan(t *testing.T, dir string, addrs ...string) *Report {
	t.Helper()
	proc := t.TempDir()
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address st\n")
	for _, a := range addrs {
		_, port, _ := net.SplitHostPort(a)
		p, _ := net.LookupPort("tcp", port)
		b.WriteString("  0: 0100007F:" + strings.ToUpper(big.NewInt(int64(p)).Text(16)) + " 00000000:0000 0A 0:0 0:0 0 0 0 99 1\n")
	}
	if err := os.MkdirAll(filepath.Join(proc, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "net", "tcp"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Options{Paths: []string{dir}, OnlyPaths: true, procRoot: proc})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestScanFindsServiceThatDidNotReload(t *testing.T) {
	served, renewed := makeCert(t, oldCert), makeCert(t, newCert)
	dir := t.TempDir()
	write(t, dir+"/live/fullchain.pem", renewed)
	write(t, dir+"/live/cert.pem", renewed)

	rep := scan(t, dir, serve(t, &tls.Config{Certificates: []tls.Certificate{served}}))
	if len(rep.Services) != 1 || rep.Services[0].Newer == nil {
		t.Fatalf("services = %+v, want one with a newer certificate", rep.Services)
	}
	n := rep.Services[0].Newer
	if n.Fingerprint != Fingerprint(renewed.Leaf) || n.OldPath != "" || filepath.Base(n.Path) != "fullchain.pem" {
		t.Errorf("newer = %+v", n)
	}
	if len(rep.Files) != 1 {
		t.Errorf("files = %+v, want cert.pem and fullchain.pem counted once", rep.Files)
	}
	var out bytes.Buffer
	if err := rep.WriteText(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"OLD CERTIFICATE STILL IN USE  shop.example.com", "in 7 days", "in 88 days", "1 problem."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, out.String())
		}
	}
}

func TestScanFindsOldCopyAndIgnoresHealthyVhost(t *testing.T) {
	oldLeaf, renewed := makeCert(t, oldCert), makeCert(t, newCert)
	other := makeCert(t, with(newCert, func(o *certOpts) { o.names = []string{"blog.example.com"} }))
	dir := t.TempDir()
	write(t, dir+"/live/shop/fullchain.pem", renewed)
	write(t, dir+"/live/blog/fullchain.pem", other)
	write(t, dir+"/postfix/cert.pem", oldLeaf)

	rep := scan(t, dir, serve(t, &tls.Config{Certificates: []tls.Certificate{other, oldLeaf}}))
	if len(rep.Services) != 2 {
		t.Fatalf("services = %+v, want both names on the port", rep.Services)
	}
	for _, s := range rep.Services {
		switch s.Name {
		case "shop.example.com":
			if s.Newer == nil || s.Newer.OldPath != dir+"/postfix/cert.pem" {
				t.Errorf("shop: newer = %+v, want the old copy named", s.Newer)
			}
		case "blog.example.com":
			if s.Newer != nil {
				t.Errorf("blog is up to date, got %+v", s.Newer)
			}
		default:
			t.Errorf("unexpected service %+v", s)
		}
	}
}

func TestScanHealthyServerHasNoProblems(t *testing.T) {
	c := makeCert(t, newCert)
	dir := t.TempDir()
	write(t, dir+"/fullchain.pem", c)
	expired := makeCert(t, with(oldCert, func(o *certOpts) { o.from, o.to = -200*day, -100*day }))
	write(t, dir+"/old/forgotten.pem", expired)
	rep := scan(t, dir, serve(t, &tls.Config{Certificates: []tls.Certificate{c}}))
	if rep.Problems() != 0 {
		t.Errorf("problems = %d, want 0 (an unused expired file is not a problem)", rep.Problems())
	}
}

func TestProbeReadsCertificateWhenClientCertIsRequired(t *testing.T) {
	c := makeCert(t, newCert)
	for _, max := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		addr := serve(t, &tls.Config{Certificates: []tls.Certificate{c}, ClientAuth: tls.RequireAndVerifyClientCert, MaxVersion: max})
		got, err := probe(context.Background(), addr, "", 2*time.Second)
		if err != nil || !got.Equal(c.Leaf) {
			t.Errorf("max version %x: %v", max, err)
		}
	}
}

func TestStartTLS(t *testing.T) {
	c := makeCert(t, newCert)
	for port, greet := range map[string]func(net.Conn, *bufio.Reader){
		"587": func(conn net.Conn, r *bufio.Reader) {
			_, _ = io.WriteString(conn, "220 mail\r\n")
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(conn, "250-mail\r\n250 STARTTLS\r\n")
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(conn, "220 go\r\n")
		},
		"143": func(conn net.Conn, r *bufio.Reader) {
			_, _ = io.WriteString(conn, "* OK ready\r\n")
			_, _ = r.ReadString('\n')
			_, _ = io.WriteString(conn, "a1 OK begin\r\n")
		},
		"5432": func(conn net.Conn, r *bufio.Reader) {
			_, _ = io.ReadFull(r, make([]byte, 8))
			_, _ = io.WriteString(conn, "S")
		},
	} {
		client, server := net.Pipe()
		go func() {
			greet(server, bufio.NewReaderSize(server, 16))
			_ = tls.Server(server, &tls.Config{Certificates: []tls.Certificate{c}}).Handshake()
		}()
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))
		if err := startTLS(client, port); err != nil {
			t.Errorf("port %s: %v", port, err)
			continue
		}
		conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true})
		if err := conn.Handshake(); err != nil {
			t.Errorf("port %s handshake: %v", port, err)
		}
		_ = client.Close()
	}
}

func TestKeyFilesAreNeverCandidates(t *testing.T) {
	for name, want := range map[string]bool{
		"fullchain.pem": true, "tls.crt": true, "server.cer": true,
		"privkey.pem": false, "privkey1.pem": false, "server.key": false, "server-key.pem": false,
		"key.pem": false, "site.key.pem": false, "ssl-cert-private.pem": false, "ca-certificates.crt": false,
	} {
		if got := isCertFile(name); got != want {
			t.Errorf("isCertFile(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestLinksToKeysAndBundlesAreNotOpened(t *testing.T) {
	dir, store := t.TempDir(), t.TempDir() // store is outside the scanned folder
	c := makeCert(t, newCert)
	write(t, filepath.Join(dir, "real.pem"), c)
	for _, target := range []string{"site.key", "ca-certificates.crt"} {
		write(t, filepath.Join(store, target), c)
		if err := os.Symlink(filepath.Join(store, target), filepath.Join(dir, target+".pem")); err != nil {
			t.Fatal(err)
		}
	}
	got := findDiskCerts([]string{dir}, func(string) {})
	if len(got) != 1 || filepath.Base(got[0].Path) != "real.pem" {
		t.Errorf("found %+v, want only real.pem", got)
	}
}

func TestParseProcNet(t *testing.T) {
	in := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1
   1: 0100007F:C350 0100007F:01BB 01 00000000:00000000 00:00000000 00000000     0        0 12 1
   2: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 13 1
   3: 0000000000000000FFFF00000100007F:0050 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 14 1
`
	got := parseProcNet(strings.NewReader(in))
	want := []string{"127.0.0.1:443", "[::]:8443", "127.0.0.1:80"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].addr.String() != want[i] {
			t.Errorf("%d: got %s, want %s", i, got[i].addr, want[i])
		}
	}
}

func TestTargetsAndNetworks(t *testing.T) {
	jobs, err := remoteJobs(Options{Targets: []string{"ldap.corp:636", "10.0.0.5", "[fd00::1]:8443"}, Networks: []string{"10.1.2.3/30"}, NetworkPorts: []int{443}}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	var addrs []string
	for _, j := range jobs {
		addrs = append(addrs, j.addr+"/"+j.name)
	}
	want := "ldap.corp:636/ldap.corp 10.0.0.5:443/ [fd00::1]:8443/ 10.1.2.0:443/ 10.1.2.1:443/ 10.1.2.2:443/ 10.1.2.3:443/"
	if got := strings.Join(addrs, " "); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, bad := range []string{"8.8.8.0/24", "10.0.0.0/8", "nonsense"} {
		if _, err := remoteJobs(Options{Networks: []string{bad}}, func(string) {}); err == nil {
			t.Errorf("network %s accepted", bad)
		}
	}
}

func TestNetworkSweepFindsOnlyWhatAnswers(t *testing.T) {
	addr := serve(t, &tls.Config{Certificates: []tls.Certificate{makeCert(t, newCert)}})
	port := int(netip.MustParseAddrPort(addr).Port())
	rep, err := Run(context.Background(), Options{Networks: []string{"127.0.0.0/29", "127.0.0.1/32"}, NetworkPorts: []int{port}, OnlyPaths: true, SkipLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Services) != 1 || rep.Services[0].Address != addr || !rep.Services[0].Remote {
		t.Errorf("services = %+v, want one at %s", rep.Services, addr)
	}
	if len(rep.Unreachable) != 0 {
		t.Errorf("empty addresses of a range were reported: %v", rep.Unreachable)
	}
}

func TestAttachedNetworks(t *testing.T) {
	var in []ifaceAddr
	for _, s := range []string{
		"eth0 10.0.5.7/24", "eth0 10.0.5.8/24", "ens4 172.20.9.1/16", "eth1 203.0.113.4/24", "eth2 10.1.1.1/32",
		"eth0 fd00::5/64", "docker0 172.17.0.1/16", "br-1a2b 172.18.0.1/24", "wg0 10.99.0.2/24",
	} {
		name, addr, _ := strings.Cut(s, " ")
		in = append(in, ifaceAddr{name, netip.MustParsePrefix(addr)})
	}
	var warnings []string
	got := strings.Join(attachedNetworks(in, func(w string) { warnings = append(warnings, w) }), " ")
	if want := "10.0.5.0/24 172.20.9.0/24"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "172.20.0.0/16") {
		t.Errorf("warnings = %q", warnings)
	}
}

func TestNamesFromCertificatesCannotControlTheTerminal(t *testing.T) {
	c := makeCert(t, certOpts{names: []string{"a.example"}, issuerOrg: "Evil\x1b[2J\x07", from: -day, to: day})
	if d := describe(c.Leaf); strings.ContainsAny(d.IssuerOrg, "\x1b\x07") {
		t.Errorf("issuer = %q", d.IssuerOrg)
	}
}

func TestPathsFromConfig(t *testing.T) {
	dir := t.TempDir()
	conf := "server {\n  ssl_certificate /srv/tls/shop.pem;\n  ssl_certificate_key /srv/tls/shop.key;\n  # ssl_certificate /old/unused.pem;\n}\n"
	if err := os.WriteFile(dir+"/site.conf", []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	// A key behind a harmless name must not be read. This one names a file, so
	// opening it would show.
	key := filepath.Join(t.TempDir(), "site.key")
	if err := os.WriteFile(key, []byte("/from/the/key.pem.crt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(key, dir+"/current"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(pathsFromConfig([]string{dir}), " "); got != "/srv/tls/shop.pem" {
		t.Errorf("got %q", got)
	}
}

func TestLeftovers(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	old := Certificate{Fingerprint: "old", Names: []string{"a.example"}, KeyAlgorithm: "ECDSA", NotBefore: now.Add(-85 * day), NotAfter: now.Add(5 * day)}
	renewed := old
	renewed.Fingerprint, renewed.NotBefore, renewed.NotAfter = "new", now.Add(-day), now.Add(89*day)
	rsa := renewed
	rsa.KeyAlgorithm = "RSA"
	ancient := Certificate{Fingerprint: "old", NotAfter: now.Add(-400 * day)}
	serving := []Service{{Fingerprint: "old"}}

	for name, tc := range map[string]struct {
		certs    []Certificate
		services []Service
		want     bool
	}{
		"replaced":                  {[]Certificate{old, renewed}, nil, true},
		"replaced but still served": {[]Certificate{old, renewed}, serving, false},
		"no replacement":            {[]Certificate{old}, nil, false},
		"other key algorithm":       {[]Certificate{old, rsa}, nil, false},
		"expired long ago":          {[]Certificate{ancient}, nil, true},
	} {
		r := &Report{ScannedAt: now, Certificates: tc.certs, Services: tc.services}
		if got := r.Leftovers()["old"]; got != tc.want {
			t.Errorf("%s: leftover = %v, want %v", name, got, tc.want)
		}
		if r.Leftovers()["new"] {
			t.Errorf("%s: the replacement counts as a leftover", name)
		}
	}
}

func TestExpiresSoon(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name           string
		lifetime, left time.Duration
		want           bool
	}{
		{"a year, 15 days left", 365 * day, 15*day + time.Hour, false},
		{"a year, 14 days left", 365 * day, 14*day + time.Hour, true},
		{"90 days, 14 left", 90 * day, 14 * day, true},
		{"45 days, just renewed", 45 * day, 44 * day, false},
		{"45 days, renewal day", 45 * day, 15 * day, false},
		{"45 days, renewal late", 45 * day, 11 * day, true},
		{"6 days, fresh", 6 * day, 5 * day, false},
		{"step-ca default, fresh", day, 23 * time.Hour, false},
		{"step-ca default, renewal due", day, 8 * time.Hour, false},
		{"step-ca default, renewal late", day, 5 * time.Hour, true},
		{"step-ca default, expired", day, -time.Hour, true},
	} {
		c := Certificate{NotBefore: now.Add(tc.left - tc.lifetime), NotAfter: now.Add(tc.left)}
		if got := c.ExpiresSoon(now); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestShortLivedCertificateIsNotAProblem(t *testing.T) {
	now := time.Now()
	fresh := Certificate{Fingerprint: "a", Names: []string{"svc.internal"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(23 * time.Hour)}
	r := &Report{ScannedAt: now, Certificates: []Certificate{fresh}, Services: []Service{{Fingerprint: "a"}}}
	if n := r.Problems(); n != 0 {
		t.Errorf("a day-long certificate issued an hour ago counts as %d problems", n)
	}
}
