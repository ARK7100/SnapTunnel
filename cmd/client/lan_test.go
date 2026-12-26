package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func ifc(name string, up, loop bool, ips ...string) ifaceInfo {
	i := ifaceInfo{Name: name, Up: up, Loopback: loop}
	for _, s := range ips {
		i.IPs = append(i.IPs, net.ParseIP(s))
	}
	return i
}

func ipsOf(l []lanIP) []string {
	var out []string
	for _, c := range l {
		out = append(out, c.IP)
	}
	return out
}

func TestIsVirtualIface(t *testing.T) {
	for _, n := range []string{
		"VMware Network Adapter VMnet8", "vmnet1", "VirtualBox Host-Only Network", "vboxnet0", "vEthernet (Default Switch)",
		"Hyper-V Virtual Ethernet Adapter", "docker0", "br-docker", "WSL (Hyper-V firewall)", "Bluetooth Network Connection",
		"Tailscale", "ZeroTier One [8056c2e21c000001]", "Loopback Pseudo-Interface 1", "Teredo Tunneling Pseudo-Interface",
		"isatap.{ABC}", "DOCKER", "Local Area Connection* VMWARE",
	} {
		if !isVirtualIface(n) {
			t.Errorf("%q should be virtual", n)
		}
	}
	for _, n := range []string{"Wi-Fi", "Ethernet", "Ethernet 2", "eth0", "en0", "wlan0", "Local Area Connection", "Realtek PCIe GbE"} {
		if isVirtualIface(n) {
			t.Errorf("%q should be real", n)
		}
	}
}

func TestRankLANIPsFiltersAndOrders(t *testing.T) {
	ifaces := []ifaceInfo{
		ifc("vEthernet (WSL)", true, false, "172.28.64.1"),
		ifc("VMware Network Adapter VMnet8", true, false, "192.168.136.1"),
		ifc("Ethernet", true, false, "10.0.0.5", "169.254.7.7", "fe80::1", "2001:db8::5"),
		ifc("Wi-Fi", true, false, "192.168.1.25"),
		ifc("Loopback Pseudo-Interface 1", true, true, "127.0.0.1"),
		ifc("lo", true, true, "127.0.0.1"),
		ifc("Wi-Fi 2", false, false, "192.168.9.9"), // down
		ifc("Bluetooth Network Connection", true, false, "192.168.44.2"),
		ifc("Tailscale", true, false, "100.101.102.103"),
		ifc("docker0", true, false, "172.17.0.1"),
		ifc("Ethernet 3", true, false, "0.0.0.0", "224.0.0.1"),
	}
	got := rankLANIPs(ifaces, "192.168.1.25")
	want := []string{
		"192.168.1.25",                  // the default route's address on a real adapter
		"10.0.0.5",                      // other real adapter
		"192.168.136.1", "192.168.44.2", // virtual adapters last, 192.168 first
		"172.28.64.1", "172.17.0.1", // then 172.16/12
		"100.101.102.103", // overlay range last
	}
	if g := strings.Join(ipsOf(got), " "); g != strings.Join(want, " ") {
		t.Fatalf("order:\n got %v\nwant %v", ipsOf(got), want)
	}
	virt := map[string]bool{"192.168.1.25": false, "10.0.0.5": false, "192.168.136.1": true, "192.168.44.2": true, "172.28.64.1": true, "172.17.0.1": true, "100.101.102.103": true}
	for _, c := range got {
		if c.Virtual != virt[c.IP] || c.Iface == "" {
			t.Errorf("%+v", c)
		}
	}
	if r := recommendedLANIP(got); r != "192.168.1.25" {
		t.Errorf("recommended %q", r)
	}
}

func TestRankLANIPsRouteAddressWinsAndFallbackOrder(t *testing.T) {
	ifaces := []ifaceInfo{
		ifc("Wi-Fi", true, false, "192.168.1.25"),
		ifc("Ethernet", true, false, "10.0.0.5"),
		ifc("eth9", true, false, "172.20.1.1"),
	}
	if g := ipsOf(rankLANIPs(ifaces, "10.0.0.5")); g[0] != "10.0.0.5" || g[1] != "192.168.1.25" || g[2] != "172.20.1.1" {
		t.Errorf("route 10.0.0.5: %v", g)
	}
	// No route information (offline): private ranges by likelihood, 192.168 first.
	if g := ipsOf(rankLANIPs(ifaces, "")); g[0] != "192.168.1.25" || g[1] != "10.0.0.5" || g[2] != "172.20.1.1" {
		t.Errorf("no route: %v", g)
	}
	// A route address that no adapter owns changes nothing.
	if g := ipsOf(rankLANIPs(ifaces, "8.8.8.8")); g[0] != "192.168.1.25" {
		t.Errorf("foreign route: %v", g)
	}
	// A public address on a real adapter ranks below private ones; case-insensitive names.
	mixed := []ifaceInfo{ifc("Ethernet", true, false, "203.0.113.9"), ifc("VIRTUALBOX Host-Only", true, false, "192.168.56.1"), ifc("Wi-Fi", true, false, "10.1.1.1")}
	got := rankLANIPs(mixed, "203.0.113.9")
	if g := ipsOf(got); g[0] != "203.0.113.9" || g[1] != "10.1.1.1" || g[2] != "192.168.56.1" || !got[2].Virtual {
		t.Errorf("mixed: %v %+v", g, got)
	}
	// Duplicates collapse; nothing usable gives an empty (not nil-sensitive) list.
	if g := rankLANIPs([]ifaceInfo{ifc("a", true, false, "10.0.0.1"), ifc("b", true, false, "10.0.0.1")}, ""); len(g) != 1 {
		t.Errorf("dup: %v", g)
	}
	if g := rankLANIPs([]ifaceInfo{ifc("lo", true, true, "127.0.0.1"), ifc("x", false, false, "10.0.0.1")}, ""); len(g) != 0 {
		t.Errorf("unusable: %v", g)
	}
	// Only virtual adapters: still offered, the first is recommended as a last resort.
	only := rankLANIPs([]ifaceInfo{ifc("docker0", true, false, "172.17.0.1")}, "")
	if len(only) != 1 || !only[0].Virtual || recommendedLANIP(only) != "172.17.0.1" || recommendedLANIP(nil) != "" {
		t.Errorf("only virtual: %+v", only)
	}
}

func TestOutboundIPv4UsesAConnectionlessUDPDial(t *testing.T) {
	// Dialing UDP to loopback selects the loopback address without sending a packet.
	if got := outboundIPv4("127.0.0.1:9"); got != "127.0.0.1" {
		t.Errorf("got %q", got)
	}
	// Bad targets are skipped, the next one is used.
	if got := outboundIPv4("not-a-target", "127.0.0.1:9"); got != "127.0.0.1" {
		t.Errorf("fallthrough: %q", got)
	}
	if got := outboundIPv4("not-a-target"); got != "" {
		t.Errorf("no usable target: %q", got)
	}
}

func TestDetectLANIPsOnThisMachineIsSane(t *testing.T) {
	for _, c := range rankLANIPs(systemIfaces(), outboundIPv4("1.1.1.1:80", "8.8.8.8:80")) {
		ip := net.ParseIP(c.IP)
		if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || c.Iface == "" {
			t.Errorf("unsuitable candidate %+v", c)
		}
	}
}

func withLANIPs(t *testing.T, ips []lanIP) {
	t.Helper()
	old := detectLANIPs
	detectLANIPs = func() []lanIP { return ips }
	t.Cleanup(func() { detectLANIPs = old })
}

func TestLANIPsEndpointShape(t *testing.T) {
	withLANIPs(t, []lanIP{{IP: "192.168.136.1", Iface: "VMware Network Adapter VMnet8", Virtual: true}, {IP: "192.168.1.25", Iface: "Wi-Fi"}})
	h := startClient(t)
	code, raw := h.api(t, "GET", "/api/lan-ips", nil)
	var out struct {
		Recommended string `json:"recommended"`
		IPs         []struct {
			IP      string `json:"ip"`
			Iface   string `json:"iface"`
			Virtual bool   `json:"virtual"`
		} `json:"ips"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || code != 200 {
		t.Fatalf("%d %s %v", code, raw, err)
	}
	// recommended skips virtual adapters even when one was ranked first
	if out.Recommended != "192.168.1.25" || len(out.IPs) != 2 || out.IPs[0].IP != "192.168.136.1" || !out.IPs[0].Virtual || out.IPs[1].Iface != "Wi-Fi" {
		t.Fatalf("%s", raw)
	}

	withLANIPs(t, nil)
	_, raw = h.api(t, "GET", "/api/lan-ips", nil)
	if !strings.Contains(string(raw), `"recommended":""`) || !strings.Contains(string(raw), `"ips":[]`) {
		t.Fatalf("empty result must be [] not null: %s", raw)
	}
	if code, _ := h.api(t, "POST", "/api/lan-ips", nil); code != 405 {
		t.Fatalf("POST -> %d", code)
	}
}

func TestResolveScope(t *testing.T) {
	withLANIPs(t, []lanIP{{IP: "192.168.1.25", Iface: "Wi-Fi"}, {IP: "10.0.0.5", Iface: "Ethernet"}})
	type res struct{ scope, lan string }
	for name, c := range map[string]struct {
		host, scope, lan string
		want             res
		err              string
	}{
		"default is This PC":          {"127.0.0.1", "", "", res{"local", ""}, ""},
		"local ignores lanIP":         {"localhost", "LOCAL", "bogus", res{"local", ""}, ""},
		"lan picks the recommended":   {"127.0.0.1", "lan", "", res{"lan", "192.168.1.25"}, ""},
		"lan honours a real address":  {"[::1]", " lan ", "10.0.0.5", res{"lan", "10.0.0.5"}, ""},
		"lan refuses a foreign lanIP": {"127.0.0.1", "lan", "8.8.8.8", res{}, "not an address of this machine"},
		"lan refuses injection":       {"127.0.0.1", "lan", "1.2.3.4.evil.com/x", res{}, "not an address of this machine"},
		"unknown scope":               {"127.0.0.1", "wan", "", res{}, "networkScope"},
		// A remote relay: the scope is ignored, whatever it says, even if malformed.
		"remote ignores lan":   {"relay.example.com", "lan", "8.8.8.8", res{"", ""}, ""},
		"remote ignores junk":  {"203.0.113.7", "wan", "x", res{"", ""}, ""},
		"remote ignores local": {"203.0.113.7", "local", "", res{"", ""}, ""},
		"remote empty":         {"relay.example.com", "", "", res{"", ""}, ""},
		"lan IP as relay host": {"192.168.1.25", "lan", "", res{"", ""}, ""}, // not loopback: never rebound
		"uppercase localhost":  {"LocalHost", "lan", "", res{"lan", "192.168.1.25"}, ""},
	} {
		s, l, err := resolveScope(c.host, c.scope, c.lan)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: err %v, want %q", name, err, c.err)
			}
			continue
		}
		if err != nil || (res{s, l}) != c.want {
			t.Errorf("%s: got (%q,%q,%v), want %+v", name, s, l, err, c.want)
		}
	}
	withLANIPs(t, nil)
	if _, _, err := resolveScope("127.0.0.1", "lan", ""); err == nil || !strings.Contains(err.Error(), "no LAN address") {
		t.Errorf("no adapters: %v", err)
	}
}
