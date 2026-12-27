package hostscan

import (
	"bufio"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Listener is a TCP port something on this machine listens on.
type Listener struct {
	Addr    netip.AddrPort // address to connect to
	PID     int            // 0 when unknown (needs root for other users' processes)
	Process string
}

// findListeners reads the listening TCP sockets of this network namespace from
// /proc. root is "/proc" outside tests.
func findListeners(root string) ([]Listener, error) {
	type sock struct {
		addr  netip.AddrPort
		inode string
	}
	var socks []sock
	var firstErr error
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(root, "net", name))
		if err != nil {
			if firstErr == nil && name == "tcp" {
				firstErr = err
			}
			continue
		}
		for _, s := range parseProcNet(f) {
			socks = append(socks, sock(s))
		}
		_ = f.Close()
	}
	if len(socks) == 0 && firstErr != nil {
		return nil, firstErr
	}

	owners := socketOwners(root)
	seen := map[int]bool{}
	var out []Listener
	for _, s := range socks {
		addr := dialable(s.addr)
		l := Listener{Addr: addr}
		if o, ok := owners[s.inode]; ok {
			l.PID, l.Process = o.pid, o.name
		}
		// One service usually listens on both 0.0.0.0 and [::]. Wildcard
		// sockets are the same service per port; specific addresses are not.
		if s.addr.Addr().IsUnspecified() {
			if seen[int(addr.Port())] {
				continue
			}
			seen[int(addr.Port())] = true
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr.Port() != out[j].Addr.Port() {
			return out[i].Addr.Port() < out[j].Addr.Port()
		}
		return out[i].Addr.Addr().Less(out[j].Addr.Addr())
	})
	return out, nil
}

type procSock struct {
	addr  netip.AddrPort
	inode string
}

// parseProcNet returns the sockets in LISTEN state from /proc/net/tcp{,6}.
func parseProcNet(r io.Reader) []procSock {
	var out []procSock
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		addr, ok := parseHexAddr(f[1])
		if !ok {
			continue
		}
		out = append(out, procSock{addr: addr, inode: f[9]})
	}
	return out
}

// parseHexAddr decodes "0100007F:01BB": the address is stored as 32-bit words
// in host byte order, which is little-endian on every platform we build for.
func parseHexAddr(s string) (netip.AddrPort, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(p)), true
}

// dialable turns a wildcard listen address into loopback.
func dialable(a netip.AddrPort) netip.AddrPort {
	if !a.Addr().IsUnspecified() {
		return a
	}
	if a.Addr().Is4() {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), a.Port())
	}
	return netip.AddrPortFrom(netip.IPv6Loopback(), a.Port())
}

type owner struct {
	pid  int
	name string
}

// socketOwners maps socket inodes to the process holding them. Without root it
// only sees the current user's processes. Workers share a socket with their
// parent, so the lowest PID wins: that's the one to reload.
func socketOwners(root string) map[string]owner {
	out := map[string]owner{}
	procs, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join(root, p.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if cur, ok := out[inode]; ok && cur.pid < pid {
				continue
			}
			if name == "" {
				comm, _ := os.ReadFile(filepath.Join(root, p.Name(), "comm"))
				name = serviceName(strings.TrimSpace(string(comm)))
			}
			out[inode] = owner{pid: pid, name: name}
		}
	}
	return out
}

// serviceName translates process names that say nothing to an admin.
func serviceName(comm string) string {
	switch comm {
	case "master": // Postfix's parent process
		return "postfix"
	default:
		return printable(comm)
	}
}
