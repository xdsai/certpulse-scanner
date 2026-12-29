package hostscan

import (
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"strings"
	"time"
)

// ExpiringSoonDays is when an expiry counts as a problem in the local report.
// Certificates that live for less than 8 weeks have less: see ExpiresSoon.
const ExpiringSoonDays = 14

// reloadCommands maps process names to the command that makes them read their
// certificate again.
var reloadCommands = map[string]string{
	"nginx":    "systemctl reload nginx",
	"apache2":  "systemctl reload apache2",
	"httpd":    "systemctl reload httpd",
	"haproxy":  "systemctl reload haproxy",
	"postfix":  "systemctl reload postfix",
	"dovecot":  "systemctl reload dovecot",
	"caddy":    "systemctl reload caddy",
	"postgres": "systemctl reload postgresql",
	"slapd":    "systemctl restart slapd",
	"envoy":    "systemctl restart envoy",
}

// Fix describes what to do about a service presenting an old certificate.
func (s *Service) Fix() string {
	if s.Newer == nil {
		return ""
	}
	who := s.Process
	if who == "" {
		who = "the service"
	}
	reload := "reload or restart " + who
	if cmd, ok := reloadCommands[s.Process]; ok {
		reload = "run: " + cmd
	}
	switch {
	case s.Remote:
		return "copy the new file to " + s.Address + " and reload the service there"
	case s.Newer.OldPath != "":
		return fmt.Sprintf("%s uses an old copy at %s. Update it, then %s", who, s.Newer.OldPath, reload)
	default:
		return who + " hasn't picked up the new file. " + strings.ToUpper(reload[:1]) + reload[1:]
	}
}

// ExpiresSoon reports whether a certificate needs attention because of its
// expiry. An internal CA such as step-ca issues for a day by default, so for a
// short lifetime the question is whether the renewal is late: clients renew
// with a third left or earlier, and this waits until less than a quarter is.
func (c *Certificate) ExpiresSoon(now time.Time) bool {
	left := c.NotAfter.Sub(now)
	if lifetime := c.NotAfter.Sub(c.NotBefore); lifetime < 4*ExpiringSoonDays*24*time.Hour {
		return left < lifetime/4
	}
	return DaysLeft(c.NotAfter, now) <= ExpiringSoonDays
}

// DaysLeft returns whole days until t, rounded down.
func DaysLeft(t, now time.Time) int { return int(math.Floor(t.Sub(now).Hours() / 24)) }

func when(t, now time.Time) string {
	d := DaysLeft(t, now)
	date := t.Format("2 Jan 2006")
	switch {
	case d < 0:
		return fmt.Sprintf("%s (expired %s ago)", date, days(-d))
	case d == 0:
		return date + " (today)"
	default:
		return fmt.Sprintf("%s (in %s)", date, days(d))
	}
}

func days(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

// Problems counts what the report says needs attention.
func (r *Report) Problems() int {
	stale, expiring := r.problems()
	return len(stale) + len(expiring)
}

// Summary counts what was found, in words.
func (r *Report) Summary() string {
	return fmt.Sprintf("%s, %s, %s", plural(len(r.Files), "certificate file"), plural(len(r.Services), "TLS service"), plural(r.Problems(), "problem"))
}

// Leftovers returns the fingerprints of certificates that are just old files:
// nothing presents them, and they expired over a month ago or have a newer
// replacement on this machine.
func (r *Report) Leftovers() map[string]bool {
	served := map[string]bool{}
	for i := range r.Services {
		served[r.Services[i].Fingerprint] = true
	}
	out := map[string]bool{}
	for i := range r.Certificates {
		c := &r.Certificates[i]
		if served[c.Fingerprint] {
			continue
		}
		if r.ScannedAt.Sub(c.NotAfter) > 30*24*time.Hour {
			out[c.Fingerprint] = true
			continue
		}
		for j := range r.Certificates {
			o := &r.Certificates[j]
			// The key algorithm has to match: servers often hold an RSA and an
			// ECDSA certificate side by side, and a scan only sees one served.
			if o.NotAfter.After(c.NotAfter) && o.NotBefore.After(c.NotBefore) && o.IsCA == c.IsCA &&
				o.KeyAlgorithm == c.KeyAlgorithm && len(c.Names) > 0 && equal(o.Names, c.Names) {
				out[c.Fingerprint] = true
				break
			}
		}
	}
	return out
}

func (r *Report) problems() (stale []Service, expiring []Certificate) {
	leftovers := r.Leftovers()
	covered := map[string]bool{}
	served := map[string]bool{}
	for _, s := range r.Services {
		served[s.Fingerprint] = true
		if s.Newer != nil {
			stale = append(stale, s)
			covered[s.Fingerprint] = true
		}
	}
	for _, c := range r.Certificates {
		expired := c.NotAfter.Before(r.ScannedAt)
		// A long-expired file nobody serves is clutter, not a problem.
		if covered[c.Fingerprint] || leftovers[c.Fingerprint] || !c.ExpiresSoon(r.ScannedAt) || (expired && !served[c.Fingerprint]) {
			continue
		}
		expiring = append(expiring, c)
	}
	sort.SliceStable(expiring, func(i, j int) bool { return expiring[i].NotAfter.Before(expiring[j].NotAfter) })
	return stale, expiring
}

func title(c *Certificate) string {
	if c.CommonName != "" && (c.IsCA || len(c.Names) == 0) {
		return c.CommonName
	}
	if len(c.Names) > 0 {
		name := c.Names[0]
		for _, n := range c.Names {
			if n == strings.ToLower(c.CommonName) {
				name = n
			}
		}
		if len(c.Names) > 1 {
			return fmt.Sprintf("%s +%d", name, len(c.Names)-1)
		}
		return name
	}
	if c.CommonName != "" {
		return c.CommonName
	}
	return "(no name)"
}

func (s *Service) where() string {
	addr := s.Address
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() && !s.Remote {
			addr = "port " + port
		}
	}
	if s.Process != "" {
		return fmt.Sprintf("%s (%s)", addr, s.Process)
	}
	return addr
}

// WriteText prints the report for a person.
func (r *Report) WriteText(w io.Writer) error {
	p := &printer{w: w}
	stale, expiring := r.problems()

	for i := range stale {
		s := &stale[i]
		old, fresh := r.Lookup(s.Fingerprint), r.Lookup(s.Newer.Fingerprint)
		name := s.Name
		if name == "" {
			name = title(old)
		}
		p.f("OLD CERTIFICATE STILL IN USE  %s\n", name)
		p.f("  serving  expires %s, %s\n", when(old.NotAfter, r.ScannedAt), s.where())
		p.f("  on disk  expires %s, %s\n", when(fresh.NotAfter, r.ScannedAt), s.Newer.Path)
		p.f("  fix      %s\n\n", s.Fix())
	}
	for i := range expiring {
		c := &expiring[i]
		label := "EXPIRES SOON"
		if DaysLeft(c.NotAfter, r.ScannedAt) < 0 {
			label = "EXPIRED"
		}
		p.f("%s  %s\n", label, title(c))
		p.f("  expires  %s\n", when(c.NotAfter, r.ScannedAt))
		for _, place := range r.places(c.Fingerprint) {
			p.f("  found    %s\n", place)
		}
		p.f("\n")
	}
	for _, u := range r.Unreachable {
		p.f("NO CERTIFICATE  %s did not answer with TLS\n\n", u)
	}

	if len(r.Certificates) == 0 {
		p.f("No certificates found.\n")
	} else {
		certs := append([]Certificate(nil), r.Certificates...)
		sort.SliceStable(certs, func(i, j int) bool { return certs[i].NotAfter.Before(certs[j].NotAfter) })
		p.f("%-36s  %-12s  %s\n", "CERTIFICATE", "EXPIRES", "WHERE")
		for i := range certs {
			c := &certs[i]
			places := r.places(c.Fingerprint)
			for n, place := range places {
				if n == 0 {
					p.f("%-36s  %-12s  %s\n", clip(title(c), 36), c.NotAfter.Format("2 Jan 2006"), place)
				} else {
					p.f("%-36s  %-12s  %s\n", "", "", place)
				}
			}
		}
	}

	p.f("\n%s.\n", r.Summary())
	for _, m := range r.Warnings {
		p.f("Note: %s.\n", m)
	}
	return p.err
}

func (r *Report) places(fp string) []string {
	var out []string
	seen := map[string]bool{} // one service often listens on 127.0.0.1 and ::1
	for i := range r.Services {
		if w := r.Services[i].where(); r.Services[i].Fingerprint == fp && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	for _, f := range r.Files {
		if f.Fingerprint == fp {
			out = append(out, f.Path)
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

type printer struct {
	w   io.Writer
	err error
}

func (p *printer) f(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}
