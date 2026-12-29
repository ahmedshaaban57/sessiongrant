package svcaddr

import (
	"net/netip"
	"testing"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"10.20.0.15:443": "10.20.0.15:443", "10.20.0.15:443/tcp": "10.20.0.15:443", "10.20.0.15:53/udp": "10.20.0.15:53/udp",
		"[fd00:20::15]:443": "[fd00:20::15]:443", "[FD00:20:0::15]:53/udp": "[fd00:20::15]:53/udp",
	} {
		a, err := Parse(in)
		if err != nil || a.String() != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", in, a, err, want)
		}
		if again, err := Parse(a.String()); err != nil || again != a {
			t.Errorf("%q does not read back: %v, %v", a, again, err)
		}
	}
	for _, in := range []string{"", "10.20.0.15", "10.20.0.15:0", "10.20.0.15:65536", "plc:443", "10.20.0.15:53/UDP", "10.20.0.15:53/", "10.20.0.15:53/udp/udp",
		"10.20.0.15:53/sctp", " 10.20.0.15:53", "10.20.0.15:53/udp ", "fd00::1:443", "[fe80::1%eth0]:443", "[::ffff:10.20.0.15]:443", "10.20.0.15:+53", "010.20.0.15:53"} {
		if a, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %q, want an error", in, a)
		}
	}
}

func TestUsable(t *testing.T) {
	for in, ok := range map[string]bool{"10.0.0.1:1": true, "[fd00::1]:1/udp": true, "0.0.0.0:1": false, "224.0.0.1:1/udp": false, "255.255.255.255:1/udp": false,
		"169.254.1.1:1": false, "[::]:1": false, "[ff02::1]:1/udp": false, "[fe80::1]:1": false} {
		a, err := Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.Usable() == nil; got != ok {
			t.Errorf("%s usable = %v, want %v", in, got, ok)
		}
	}
}

func TestTunnel6(t *testing.T) {
	a, b := Tunnel6(netip.MustParseAddr("100.64.0.2")), Tunnel6(netip.MustParseAddr("100.64.0.3"))
	if a.String() != "fd53:6772:616e:7400::6440:2" || a == b || !Tunnel6Prefix.Contains(a) {
		t.Fatalf("got %s and %s", a, b)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"10.20.0.15:443", "10.20.0.15:53/udp", "[fd00:20::15]:443", "[::ffff:10.0.0.1]:1/udp"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := Parse(s)
		if err != nil {
			return
		}
		// One address has one spelling, or two services could hide behind one door.
		if b, err := Parse(a.String()); err != nil || b != a {
			t.Fatalf("%q reads as %v, which reads back as %v, %v", s, a, b, err)
		}
	})
}
