package hostscan

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// AutoNetwork stands for the private networks this machine is attached to.
const AutoNetwork = "auto"

type ifaceAddr struct {
	name string
	addr netip.Prefix // the machine's own address with the network's length
}

// virtualInterfaces are prefixes of interfaces that lead to containers,
// virtual machines or tunnels, not to the network the machine is in.
var virtualInterfaces = []string{
	"br-", "cali", "cilium", "cni", "docker", "flannel", "kube", "lxc", "podman",
	"tailscale", "tun", "veth", "virbr", "vxlan", "wg", "zt",
}

func listInterfaces() ([]ifaceAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []ifaceAddr
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue // the interface just disappeared
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, ifaceAddr{name: i.Name, addr: p})
			}
		}
	}
	return out, nil
}

// attachedNetworks returns the private IPv4 ranges behind the machine's real
// interfaces. Of a range too large to check, it returns the /24 around the
// machine.
func attachedNetworks(ifaces []ifaceAddr, warn func(string)) []string {
	var out []string
	seen := map[netip.Prefix]bool{}
	for _, i := range ifaces {
		a := i.addr.Addr()
		if !a.Is4() || !a.IsPrivate() || i.addr.Bits() > 30 || isVirtual(i.name) {
			continue
		}
		p := i.addr.Masked()
		if 1<<(32-p.Bits()) > maxNetworkHosts {
			small := netip.PrefixFrom(a, 24).Masked()
			warn(fmt.Sprintf("network %s is large, so only %s was checked; add others with --network", p, small))
			p = small
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p.String())
		}
	}
	return out
}

func isVirtual(name string) bool {
	for _, p := range virtualInterfaces {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
