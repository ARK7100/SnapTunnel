package main

import (
	"net"
	"net/http"
	"sort"
	"strings"
)

// lanIP is one candidate address a phone on the same Wi-Fi could reach.
type lanIP struct {
	IP      string `json:"ip"`
	Iface   string `json:"iface"`
	Virtual bool   `json:"virtual"`
}

// ifaceInfo is the part of net.Interface the ranking needs; it exists so the
// ranking can be tested with synthetic adapters.
type ifaceInfo struct {
	Name     string
	Up       bool
	Loopback bool
	IPs      []net.IP
}

// virtualNames are case-insensitive substrings of adapter names that are not
// the machine's real LAN link (hypervisors, containers, VPN overlays, ...).
var virtualNames = []string{
	"vmware", "vmnet", "virtualbox", "vbox", "vethernet", "hyper-v", "docker", "wsl",
	"bluetooth", "tailscale", "zerotier", "loopback", "teredo", "isatap",
}

func isVirtualIface(name string) bool {
	n := strings.ToLower(name)
	for _, v := range virtualNames {
		if strings.Contains(n, v) {
			return true
		}
	}
	return false
}

// ipRank orders RFC 1918 classes: home routers hand out 192.168/16, offices
// 10/8, and 172.16/12 is the usual container-bridge range, so it goes last.
func ipRank(ip net.IP) int {
	ip4 := ip.To4()
	switch {
	case ip4 == nil:
		return 9
	case ip4[0] == 192 && ip4[1] == 168:
		return 0
	case ip4[0] == 10:
		return 1
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return 2
	case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127: // CGNAT / overlay range, not a LAN
		return 3
	}
	return 4 // public or unusual
}

// rankLANIPs turns adapters into ranked IPv4 candidates, best first. Down,
// loopback and link-local (169.254/16) addresses and everything non-IPv4 are
// dropped. Order: real adapters before virtual ones; within each, the address
// the default route uses (routeIP) first, then private ranges by likelihood;
// ties keep adapter order.
func rankLANIPs(ifaces []ifaceInfo, routeIP string) []lanIP {
	type cand struct {
		lanIP
		score, idx int
	}
	var cs []cand
	seen := map[string]bool{}
	for _, ifc := range ifaces {
		if !ifc.Up || ifc.Loopback {
			continue
		}
		for _, ip := range ifc.IPs {
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsMulticast() || ip4.IsLinkLocalUnicast() {
				continue
			}
			s := ip4.String()
			if seen[s] {
				continue
			}
			seen[s] = true
			c := cand{lanIP: lanIP{IP: s, Iface: ifc.Name, Virtual: isVirtualIface(ifc.Name)}, idx: len(cs)}
			if c.Virtual {
				c.score += 1000
			}
			if s != routeIP {
				c.score += 100
			}
			c.score += ipRank(ip4) * 10
			cs = append(cs, c)
		}
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].score < cs[j].score })
	out := make([]lanIP, len(cs))
	for i, c := range cs {
		out[i] = c.lanIP
	}
	return out
}

// outboundIPv4 asks the OS which local address it would use to reach the
// internet. A UDP "connection" only selects a route; no packet is ever sent.
// target is a parameter for tests.
func outboundIPv4(targets ...string) string {
	for _, t := range targets {
		c, err := net.Dial("udp4", t)
		if err != nil {
			continue
		}
		a, ok := c.LocalAddr().(*net.UDPAddr)
		_ = c.Close()
		if ok && a.IP.To4() != nil && !a.IP.IsUnspecified() {
			return a.IP.String()
		}
	}
	return ""
}

// systemIfaces reads the machine's adapters.
func systemIfaces() []ifaceInfo {
	nis, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifaceInfo
	for _, ni := range nis {
		info := ifaceInfo{Name: ni.Name, Up: ni.Flags&net.FlagUp != 0, Loopback: ni.Flags&net.FlagLoopback != 0}
		addrs, err := ni.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				info.IPs = append(info.IPs, v.IP)
			case *net.IPAddr:
				info.IPs = append(info.IPs, v.IP)
			}
		}
		out = append(out, info)
	}
	return out
}

// detectLANIPs returns this machine's IPv4 LAN candidates, best first. It is a
// variable so tests can substitute a fixed machine.
var detectLANIPs = func() []lanIP {
	return rankLANIPs(systemIfaces(), outboundIPv4("1.1.1.1:80", "8.8.8.8:80"))
}

// recommendedLANIP is the first non-virtual candidate, else the first of any.
func recommendedLANIP(ips []lanIP) string {
	for _, c := range ips {
		if !c.Virtual {
			return c.IP
		}
	}
	if len(ips) > 0 {
		return ips[0].IP
	}
	return ""
}

func handleLANIPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		jsonError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	ips := detectLANIPs()
	if ips == nil {
		ips = []lanIP{} // "[]", never null
	}
	writeJSON(w, http.StatusOK, struct {
		Recommended string  `json:"recommended"`
		IPs         []lanIP `json:"ips"`
	}{recommendedLANIP(ips), ips})
}

// validLANIP reports whether ip is one of this machine's detected candidates:
// the "lanIP" a request names ends up in a public URL, so it must be a real
// local address, not arbitrary text.
func validLANIP(ip string) bool {
	for _, c := range detectLANIPs() {
		if c.IP == ip {
			return true
		}
	}
	return false
}
