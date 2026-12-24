package controller

import "testing"

// The address goes into a config file as it is, so it must not be able to
// carry a second line or a second setting.
func TestCheckEndpoint(t *testing.T) {
	for s, ok := range map[string]bool{
		"vpn.example.com:51820": true, "203.0.113.7:51820": true, "[2001:db8::1]:51820": true, "gw:1": true,
		"": false, "vpn.example.com": false, "vpn.example.com:0": false, "vpn.example.com:70000": false, ":51820": false,
		"0.0.0.0:51820": false, "a b:1": false, "gw\nPostUp = x:1": false, "gw:1\nPostUp = x": false, "-gw:1": false, "gw..x:1": false, "[fe80::1%x]:1": false,
	} {
		if got := checkEndpoint(s) == nil; got != ok {
			t.Errorf("%q: accepted=%v, want %v", s, got, ok)
		}
	}
}
