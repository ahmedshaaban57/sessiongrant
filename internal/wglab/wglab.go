//go:build linux

// Package wglab builds a self-contained WireGuard test network inside the
// current network namespace. It is a test fixture, not product code: run it
// only in a throwaway namespace (`unshare -n -m`), because it brings up
// loopback, adds service addresses and creates a TUN device.
//
//   - Gateway: a userspace WireGuard device (wireguard-go on a kernel TUN
//     interface) with a UAPI socket, so the agent configures it through
//     wgctrl exactly as it would a kernel WireGuard device. Packets that come
//     out of the tunnel go through the kernel's netfilter hooks, so the
//     agent's nftables rules decide.
//   - Services: TCP or UDP echo servers on their real service addresses, bound to
//     loopback in the namespace.
//   - Clients: one userspace WireGuard device per engineer device, each with
//     its own TCP/IP stack (gVisor netstack), sending encrypted UDP to the
//     gateway. A dial from a client is a real TCP connection through the
//     tunnel and the kernel firewall.
package wglab

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/svcaddr"
)

// ClientSpec describes one engineer device.
type ClientSpec struct {
	Name    string
	Private wgtypes.Key
	Addr    netip.Addr // tunnel address, e.g. 100.64.0.2
}

// Config describes the lab.
type Config struct {
	Iface       string       // gateway interface name, e.g. pacpwg0
	ListenPort  int          // gateway UDP port on loopback
	GatewayAddr netip.Prefix // e.g. 100.64.0.1/24
	Services    []string     // echo services hosted on loopback (see svcaddr)
	Clients     []ClientSpec
	// Routed is what clients send into the tunnel (their AllowedIPs for the
	// gateway peer), e.g. 100.64.0.0/24 and 10.20.0.0/24.
	Routed []netip.Prefix
}

// Lab is a running fixture.
type Lab struct {
	cfg        Config
	GatewayKey wgtypes.Key
	gw         *device.Device
	uapi       net.Listener
	listeners  []net.Listener
	packets    []net.PacketConn
	clients    map[string]*Client
	mu         sync.Mutex
	conns      map[string]net.Conn
	nextConn   int
}

// Client is one engineer device with its own network stack.
type Client struct {
	Spec ClientSpec
	dev  *device.Device
	net  *netstack.Net
}

// hexKey is a key the way wireguard-go wants it.
func hexKey(k wgtypes.Key) string { return hex.EncodeToString(k[:]) }

// Start builds the lab. Call Close to tear it down.
func Start(cfg Config) (*Lab, error) {
	l := &Lab{cfg: cfg, clients: map[string]*Client{}, conns: map[string]net.Conn{}}
	ok := false
	defer func() {
		if !ok {
			l.Close()
		}
	}()
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return nil, fmt.Errorf("loopback: %w", err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		return nil, fmt.Errorf("loopback up: %w", err)
	}
	for _, s := range cfg.Services {
		sa, err := svcaddr.Parse(s)
		if err != nil {
			return nil, err
		}
		host := sa.Addr().String()
		a, err := netlink.ParseAddr(netip.PrefixFrom(sa.Addr(), sa.Addr().BitLen()).String())
		if err != nil {
			return nil, err
		}
		if err := netlink.AddrAdd(lo, a); err != nil && !errors.Is(err, errExist) && !strings.Contains(err.Error(), "exists") {
			return nil, fmt.Errorf("add %s to lo: %w", host, err)
		}
		if sa.UDP {
			pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(sa.AddrPort))
			if err != nil {
				return nil, err
			}
			l.packets = append(l.packets, pc)
			go servePackets(pc, s)
			continue
		}
		ln, err := net.Listen("tcp", s)
		if err != nil {
			return nil, err
		}
		l.listeners = append(l.listeners, ln)
		go serveEcho(ln, s)
	}

	gk, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	l.GatewayKey = gk.PublicKey()
	tdev, err := tun.CreateTUN(cfg.Iface, device.DefaultMTU)
	if err != nil {
		return nil, fmt.Errorf("create TUN %s: %w", cfg.Iface, err)
	}
	l.gw = device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "gw: "))
	if err := l.gw.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hexKey(gk), cfg.ListenPort)); err != nil {
		return nil, fmt.Errorf("configure gateway: %w", err)
	}
	if err := l.gw.Up(); err != nil {
		return nil, err
	}
	f, err := ipc.UAPIOpen(cfg.Iface)
	if err != nil {
		return nil, fmt.Errorf("UAPI socket: %w", err)
	}
	if l.uapi, err = ipc.UAPIListen(cfg.Iface, f); err != nil {
		return nil, fmt.Errorf("UAPI listen: %w", err)
	}
	go func() {
		for {
			c, err := l.uapi.Accept()
			if err != nil {
				return
			}
			go l.gw.IpcHandle(c)
		}
	}()
	link, err := netlink.LinkByName(cfg.Iface)
	if err != nil {
		return nil, err
	}
	ga, _ := netlink.ParseAddr(cfg.GatewayAddr.String())
	if err := netlink.AddrAdd(link, ga); err != nil {
		return nil, fmt.Errorf("address %s on %s: %w", cfg.GatewayAddr, cfg.Iface, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, err
	}
	// A machine without IPv6 can still run the IPv4 part of the lab.
	g6, _ := netlink.ParseAddr(netip.PrefixFrom(svcaddr.Tunnel6(cfg.GatewayAddr.Addr()), svcaddr.Tunnel6Prefix.Bits()).String())
	if err := netlink.AddrAdd(link, g6); err != nil {
		log.Printf("wglab: no IPv6 on %s: %v", cfg.Iface, err)
	}

	for _, cs := range cfg.Clients {
		ctun, cnet, err := netstack.CreateNetTUN([]netip.Addr{cs.Addr, svcaddr.Tunnel6(cs.Addr)}, nil, device.DefaultMTU)
		if err != nil {
			return nil, err
		}
		d := device.NewDevice(ctun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, cs.Name+": "))
		var b strings.Builder
		fmt.Fprintf(&b, "private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=1\n",
			hexKey(cs.Private), hexKey(l.GatewayKey), cfg.ListenPort)
		for _, p := range cfg.Routed {
			fmt.Fprintf(&b, "allowed_ip=%s\n", p)
		}
		if err := d.IpcSet(b.String()); err != nil {
			return nil, fmt.Errorf("configure client %s: %w", cs.Name, err)
		}
		if err := d.Up(); err != nil {
			return nil, err
		}
		l.clients[cs.Name] = &Client{Spec: cs, dev: d, net: cnet}
	}
	ok = true
	return l, nil
}

// AddClientFile adds a client from a WireGuard file, the kind the console gives
// out for a device. Every setting comes from the file; one it does not know is
// an error, so the file cannot be wrong without the lab noticing.
func (l *Lab) AddClientFile(name, conf string) error {
	var ipc strings.Builder
	var addrs []netip.Addr
	b64 := func(v string) (string, error) {
		k, err := wgtypes.ParseKey(v)
		return hexKey(k), err
	}
	for _, line := range strings.Split(conf, "\n") {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' || line == "[Interface]" || line == "[Peer]" {
			continue
		}
		k, v, _ := strings.Cut(line, " = ")
		var err error
		switch k {
		case "PrivateKey":
			v, err = b64(v)
			fmt.Fprintf(&ipc, "private_key=%s\n", v)
		case "Address":
			for _, a := range strings.Split(v, ", ") {
				var p netip.Prefix
				if p, err = netip.ParsePrefix(a); err != nil {
					break
				}
				addrs = append(addrs, p.Addr())
			}
		case "PublicKey":
			v, err = b64(v)
			fmt.Fprintf(&ipc, "public_key=%s\n", v)
		case "Endpoint":
			fmt.Fprintf(&ipc, "endpoint=%s\n", v)
		case "AllowedIPs":
			for _, p := range strings.Split(v, ", ") {
				fmt.Fprintf(&ipc, "allowed_ip=%s\n", p)
			}
		case "PersistentKeepalive":
			fmt.Fprintf(&ipc, "persistent_keepalive_interval=%s\n", v)
		default:
			err = errors.New("unknown setting")
		}
		if err != nil {
			return fmt.Errorf("WireGuard file, %s: %w", k, err)
		}
	}
	if len(addrs) == 0 {
		return errors.New("WireGuard file: no Address")
	}
	ctun, cnet, err := netstack.CreateNetTUN(addrs, nil, device.DefaultMTU)
	if err != nil {
		return err
	}
	d := device.NewDevice(ctun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, name+": "))
	if err := d.IpcSet(ipc.String()); err != nil {
		d.Close()
		return fmt.Errorf("configure client %s: %w", name, err)
	}
	if err := d.Up(); err != nil {
		d.Close()
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, taken := l.clients[name]; taken {
		d.Close()
		return fmt.Errorf("client %s exists", name)
	}
	l.clients[name] = &Client{Spec: ClientSpec{Name: name, Addr: addrs[0]}, dev: d, net: cnet}
	return nil
}

var errExist = errors.New("file exists")

// serveEcho is a pretend service: it says its name and repeats each line.
func serveEcho(ln net.Listener, name string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			r := bufio.NewReader(c)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if _, err := fmt.Fprintf(c, "%s says %s", name, line); err != nil {
					return
				}
			}
		}()
	}
}

// servePackets is the same for UDP.
func servePackets(pc net.PacketConn, name string) {
	b := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			return
		}
		pc.WriteTo(fmt.Appendf(nil, "%s says %s", name, b[:n]), from)
	}
}

// Close tears the lab down.
func (l *Lab) Close() {
	l.mu.Lock()
	for _, c := range l.conns {
		c.Close()
	}
	l.mu.Unlock()
	for _, c := range l.clients {
		c.dev.Close()
	}
	if l.uapi != nil {
		l.uapi.Close()
	}
	if l.gw != nil {
		l.gw.Close()
	}
	for _, ln := range l.listeners {
		ln.Close()
	}
	for _, pc := range l.packets {
		pc.Close()
	}
}

// Client returns a client by name.
func (l *Lab) Client(name string) (*Client, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.clients[name]
	return c, ok
}

// Listen accepts TCP connections on the device's own tunnel address, as a file
// share or remote desktop service on an engineer's laptop would.
func (c *Client) Listen(port uint16) (net.Listener, error) {
	return c.net.ListenTCPAddrPort(netip.AddrPortFrom(c.Spec.Addr, port))
}

// Result of one access attempt through the tunnel.
type Result struct {
	Connected bool          `json:"connected"`
	Reply     string        `json:"reply,omitempty"`
	Error     string        `json:"error,omitempty"`
	Took      time.Duration `json:"took_ns"`
}

// Verdict is CONNECTED or BLOCKED.
func (r Result) Verdict() string {
	if r.Connected {
		return "CONNECTED"
	}
	return "BLOCKED"
}

// Dial connects to a service. For UDP this sends nothing yet.
func (c *Client) Dial(ctx context.Context, addr string) (net.Conn, error) {
	a, err := svcaddr.Parse(addr)
	if err != nil {
		return nil, err
	}
	if a.UDP {
		return c.net.DialUDPAddrPort(netip.AddrPort{}, a.AddrPort)
	}
	return c.net.DialContextTCPAddrPort(ctx, a.AddrPort)
}

// Try connects from the client to addr through the tunnel,
// sends one line and waits for the echo. Anything short of a full echo
// within timeout counts as blocked.
func (c *Client) Try(ctx context.Context, addr string, timeout time.Duration) Result {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.Dial(ctx, addr)
	if err != nil {
		return Result{Error: "dial: " + err.Error(), Took: time.Since(start)}
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl)
	reply, err := roundTrip(conn, "hello from "+c.Spec.Name)
	if err != nil {
		return Result{Error: err.Error(), Took: time.Since(start)}
	}
	return Result{Connected: true, Reply: reply, Took: time.Since(start)}
}

// roundTrip sends a line and waits for the answer.
func roundTrip(conn net.Conn, msg string) (string, error) {
	if _, err := io.WriteString(conn, msg+"\n"); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	return strings.TrimSpace(line), nil
}

// Open keeps a connection open for later Echo calls (to show that removing
// a rule also cuts established connections). It returns a handle.
func (l *Lab) Open(ctx context.Context, client, addr string, timeout time.Duration) (string, Result) {
	c, ok := l.Client(client)
	if !ok {
		return "", Result{Error: "unknown client " + client}
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.Dial(ctx, addr)
	if err != nil {
		return "", Result{Error: "dial: " + err.Error(), Took: time.Since(start)}
	}
	conn.SetDeadline(time.Now().Add(timeout))
	reply, err := roundTrip(conn, "open from "+client)
	if err != nil {
		conn.Close()
		return "", Result{Error: err.Error(), Took: time.Since(start)}
	}
	l.mu.Lock()
	l.nextConn++
	id := fmt.Sprintf("c%d", l.nextConn)
	l.conns[id] = conn
	l.mu.Unlock()
	return id, Result{Connected: true, Reply: reply, Took: time.Since(start)}
}

// Echo sends one line on an open connection.
func (l *Lab) Echo(id string, timeout time.Duration) Result {
	l.mu.Lock()
	conn, ok := l.conns[id]
	l.mu.Unlock()
	if !ok {
		return Result{Error: "unknown connection " + id}
	}
	start := time.Now()
	conn.SetDeadline(time.Now().Add(timeout))
	reply, err := roundTrip(conn, "still there?")
	if err != nil {
		return Result{Error: err.Error(), Took: time.Since(start)}
	}
	return Result{Connected: true, Reply: reply, Took: time.Since(start)}
}

// LoopbackUp sets the current namespace's loopback interface up. A fresh
// network namespace starts with lo down.
func LoopbackUp() error {
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return err
	}
	return netlink.LinkSetUp(lo)
}

// ListenUDP opens a UDP port on one of the client's tunnel addresses.
func (c *Client) ListenUDP(ap netip.AddrPort) (net.PacketConn, error) {
	return c.net.ListenUDPAddrPort(ap)
}

// Route sends one more network of a client into the tunnel.
func (l *Lab) Route(client string, p netip.Prefix) error {
	c, ok := l.Client(client)
	if !ok {
		return errors.New("unknown client " + client)
	}
	return c.dev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=%s\n", hexKey(l.GatewayKey), p))
}
