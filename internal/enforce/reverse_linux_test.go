//go:build linux

package enforce_test

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/svcaddr"
	"github.com/ahmedshaaban57/sessiongrant/internal/wglab"
)

// TestServiceCannotConnectBackToTheDevice: a grant lets the device open
// connections to the service, not the other way round. A service that was
// broken into could otherwise attack the laptop: it connects from the service's
// own port, so the laptop's answers look like granted traffic.
func TestServiceCannotConnectBackToTheDevice(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	const service = "192.168.77.2:443"
	lk, _ := wgtypes.GeneratePrivateKey()
	lab, err := wglab.Start(wglab.Config{Iface: "pacpwg0", ListenPort: 51820, GatewayAddr: netip.MustParsePrefix("100.64.0.1/24"),
		Clients: []wglab.ClientSpec{{Name: "laptop", Private: lk, Addr: laptopIP}},
		Routed:  []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("192.168.77.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lab.Close)
	wg, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Teardown() })
	_, service2 := lanPID(t)
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	inService := func(script string, args ...string) *exec.Cmd {
		return exec.Command("nsenter", append([]string{"-t", strconv.Itoa(service2), "-n", "python3", "-c", script}, args...)...)
	}
	srv := inService(`
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1)
s.bind(("192.168.77.2",443)); s.listen()
while True:
    c,_=s.accept(); c.sendall(b"service says "+c.recv(100)); c.close()`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	time.Sleep(500 * time.Millisecond)

	client, _ := lab.Client("laptop")
	ln, err := client.Listen(445)
	if err != nil {
		t.Fatal(err)
	}
	reached := make(chan string, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 100)
			n, _ := c.Read(b)
			reached <- string(b[:n])
			c.Close()
		}
	}()
	back := func(sport string) bool {
		t.Helper()
		out, err := inService(`
import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1)
s.bind(("192.168.77.2",int(sys.argv[1]))); s.settimeout(3)
s.connect(("100.64.0.2",445)); s.sendall(b"attack"); s.shutdown(1); s.recv(1)`, sport).CombinedOutput()
		select {
		case got := <-reached:
			t.Logf("from service port %s: the laptop received %q", sport, got)
			return true
		case <-time.After(time.Second):
			t.Logf("from service port %s: nothing reached the laptop (%v: %.60s)", sport, err, lastLine(out))
			return false
		}
	}
	if err := wg.Apply(context.Background(), enforce.Rule{GrantID: "g", DeviceKey: lk.PublicKey(), TunnelIP: laptopIP, ServiceID: "s", ServiceAddr: service, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if res := client.Try(context.Background(), service, 20*time.Second); !res.Connected {
		t.Fatalf("the granted direction must work: %s", res.Error)
	}
	if back("443") {
		t.Error("the service opened a connection to the laptop from its own port")
	}
	if back("5555") {
		t.Error("the service opened a connection to the laptop")
	}
	if res := client.Try(context.Background(), service, 5*time.Second); !res.Connected {
		t.Fatalf("the granted direction must still work: %s", res.Error)
	}
}

// TestServiceCannotSendFirstOverUDP is the same for UDP, where one packet is
// already the whole attack, over IPv4 and IPv6. The service may answer the
// device and nothing else, also from the port that the grant is for.
func TestServiceCannotSendFirstOverUDP(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r, svcs := newKindRig(t)
	_, pid := lanPID(t)
	sh := func(c string) {
		t.Helper()
		if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
	}
	sh("echo 1 > /proc/sys/net/ipv4/ip_forward")
	type family struct{ name, service, device string }
	fams := []family{{"AF_INET", "192.168.77.2", laptopIP.String()}}
	if len(svcs) == 4 {
		sh("echo 1 > /proc/sys/net/ipv6/conf/all/forwarding; ip -6 addr add fd00:20::1/64 dev lan0 nodad; " +
			lanIn + "ip -6 addr add fd00:20::2/64 dev eth0 nodad; " + lanIn + "ip -6 route add default via fd00:20::1; sleep 1")
		fams = append(fams, family{"AF_INET6", "fd00:20::2", svcaddr.Tunnel6(laptopIP).String()})
	}
	// The laptop needs a route to 192.168.77.0/24 in its tunnel settings.
	if err := r.lab.Route("laptop", netip.MustParsePrefix("192.168.77.0/24")); err != nil {
		t.Fatal(err)
	}
	client, _ := r.lab.Client("laptop")
	for _, f := range fams {
		// The service echoes, and on "go" also sends to the laptop's port
		// 161: once from its own port and once from another.
		srv := exec.Command("nsenter", "-t", strconv.Itoa(pid), "-n", "python3", "-u", "-c", `
import socket,sys
fam=getattr(socket,sys.argv[1]); s=socket.socket(fam,socket.SOCK_DGRAM); s.bind((sys.argv[2],5300))
o=socket.socket(fam,socket.SOCK_DGRAM); o.bind((sys.argv[2],5301))
while True:
    d,a=s.recvfrom(9999)
    if b"attack" in d:
        s.sendto(b"attack from the service port",(sys.argv[3],161)); o.sendto(b"attack from another port",(sys.argv[3],161)); o.sendto(b"attack on the open port",a[:2])
    s.sendto(b"echo "+d[:20]+b" %d\n"%len(d),a)`, f.name, f.service, f.device)
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
		time.Sleep(500 * time.Millisecond)
		addr := f.service + ":5300/udp"
		if f.name == "AF_INET6" {
			addr = "[" + f.service + "]:5300/udp"
		}
		ln, err := client.ListenUDP(netip.AddrPortFrom(netip.MustParseAddr(f.device), 161))
		if err != nil {
			t.Fatal(err)
		}
		if err := r.wg.Apply(t.Context(), enforce.Rule{GrantID: addr, DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: addr, ServiceAddr: addr, TTL: time.Hour}); err != nil {
			t.Fatal(err)
		}
		if !r.retry(t, "laptop", addr) {
			t.Fatalf("%s: the granted direction must work", addr)
		}
		conn, err := client.Dial(t.Context(), addr)
		if err != nil {
			t.Fatal(err)
		}
		say := func(msg string) string {
			b := make([]byte, 9999)
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			conn.Write([]byte(msg))
			n, _ := conn.Read(b)
			return string(b[:n])
		}
		if got := say("attack"); got != "echo attack 6\n" {
			t.Errorf("%s: the laptop's open conversation got %q", addr, got)
		}
		b := make([]byte, 100)
		ln.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		if n, from, err := ln.ReadFrom(b); err == nil {
			t.Errorf("the service reached a port on the laptop: %q from %s", b[:n], from)
		}
		ln.Close()
		// Larger than one tunnel packet, so it travels in pieces.
		if got := say(strings.Repeat("x", 4000)); !strings.HasSuffix(got, " 4000\n") {
			t.Errorf("%s: a 4000 byte packet did not arrive whole: %q", addr, got)
		}
		conn.Close()
	}
}
