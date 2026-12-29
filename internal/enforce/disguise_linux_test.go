//go:build linux

package enforce_test

import (
	"os/exec"
	"testing"
	"time"
)

// TestGuardSeesThroughDisguisedPackets: a machine on the gateway's ordinary
// network sends the same request in shapes that have fooled packet filters:
// cut into fragments, with IPv6 extension headers in front of the ports, with
// IPv4 options, and in fragments too small to hold the whole TCP or UDP header.
func TestGuardSeesThroughDisguisedPackets(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r, svcs := newKindRig(t)
	lan(t)
	v6 := len(svcs) == 4
	if v6 {
		for _, c := range []string{"ip -6 addr add fd00:77::1/64 dev lan0 nodad", lanIn + "ip -6 addr add fd00:77::2/64 dev eth0 nodad", lanIn + "ip -6 route add default via fd00:77::1"} {
			if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", c, err, out)
			}
		}
		time.Sleep(time.Second)
	}
	const head = `
import socket,struct,sys
def udp(fam,opts=(),n=2):
    s=socket.socket(fam,socket.SOCK_DGRAM); s.settimeout(1.5)
    for o in opts: s.setsockopt(*o)
    s.connect((A6 if fam==socket.AF_INET6 else A4,7000)); s.send(b"x"*(n-1)+b"\n"); s.recv(99)
def tcp(fam,opts=()):
    s=socket.socket(fam,socket.SOCK_STREAM); s.settimeout(1.5)
    for o in opts: s.setsockopt(*o)
    s.connect((A6 if fam==socket.AF_INET6 else A4,7000)); s.send(b"x\n"); s.recv(99)
def csum(b):
    b+=b"\0"*(len(b)%2); t=sum(struct.unpack("!%dH"%(len(b)//2),b)); t=(t>>16)+(t&65535); return ~(t+(t>>16))&65535
def fragments(fam,chain=b"",first=0):
    # one UDP datagram by hand, cut after 8 bytes, the pieces sent in either order
    r=socket.socket(fam,socket.SOCK_DGRAM); r.settimeout(1.5)
    six=fam==socket.AF_INET6; r.connect((A6 if six else A4,7000)); me=r.getsockname()
    a,b=socket.inet_pton(fam,me[0]),socket.inet_pton(fam,A6 if six else A4)
    data=b"tiny pieces of one packet\n"; n=8+len(data)
    pseudo=a+b+(struct.pack("!II",n,17) if six else struct.pack("!BBH",0,17,n))
    u=struct.pack("!HHHH",me[1],7000,n,0)+data; c=csum(pseudo+u) or 65535
    u=u[:6]+struct.pack("!H",c)+u[8:]
    w=socket.socket(fam,socket.SOCK_RAW,socket.IPPROTO_RAW)
    parts=[(0,1,u[:8]),(1,1,u[8:24]),(3,0,u[24:])]
    if first: parts.reverse()
    for off,more,p in parts:
        if six:
            body=struct.pack("!BBHI",17,0,off<<3|more,77)+p
            w.sendto(struct.pack("!IHBB",6<<28,len(body),44,64)+a+b+body,(A6,0))
        else:
            w.sendto(struct.pack("!BBHHHBBH",69,0,20+len(p),77,more<<13|off,64,17,0)+a+b+p,(A4,0))
    r.recv(99)
A4,A6="10.20.0.50","fd00:20::50"
I4,I6=socket.AF_INET,socket.AF_INET6
PAD=bytes([0,0,1,4,0,0,0,0]); LONG=bytes([0,7,30,60])+b"\0"*60
OPT=lambda n,v:(socket.IPPROTO_IPV6,n,v)
`
	type shape struct {
		name, py string
		v6       bool
	}
	shapes := []shape{
		{"UDP in big fragments", "udp(I4,n=4000)", false},
		{"UDP in tiny fragments", "fragments(I4)", false},
		{"UDP in tiny fragments, last first", "fragments(I4,first=1)", false},
		{"TCP with IPv4 options", "tcp(I4,[(0,4,b'\\1'*8)])", false},
		{"IPv6 UDP in big fragments", "udp(I6,n=4000)", true},
		{"IPv6 UDP in tiny fragments", "fragments(I6)", true},
		{"IPv6 UDP in tiny fragments, last first", "fragments(I6,first=1)", true},
		{"IPv6 TCP behind destination options", "tcp(I6,[OPT(59,PAD)])", true},
		{"IPv6 TCP behind hop-by-hop options", "tcp(I6,[OPT(54,PAD)])", true},
		{"IPv6 UDP behind hop-by-hop options, in fragments", "udp(I6,[OPT(54,PAD)],4000)", true},
		{"IPv6 TCP behind long destination options", "tcp(I6,[OPT(59,LONG)])", true},
	}
	reach := func(s shape) ([]byte, bool) {
		out, err := exec.Command("sh", "-c", lanIn+`python3 -c "$1"`, "sh", head+s.py).CombinedOutput()
		return out, err == nil
	}
	tried := []shape{}
	for _, s := range shapes {
		if s.v6 && !v6 {
			continue
		}
		if out, ok := reach(s); !ok {
			t.Errorf("%s: must arrive before the guard, or this proves nothing: %s", s.name, lastLine(out))
			continue
		}
		tried = append(tried, s)
	}
	if err := r.wg.GuardServices(svcs); err != nil {
		t.Fatal(err)
	}
	for _, s := range tried {
		if _, ok := reach(s); ok {
			t.Errorf("%s: went past the guard", s.name)
		}
	}
	t.Logf("%d shapes tried", len(tried))
}
