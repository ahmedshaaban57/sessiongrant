package main

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// firewall is the real door: Linux's nftables. Here a device is named by its
// IP address, such as 10.1.0.2.
type firewall struct{}

const rules = `
table ip mini
delete table ip mini
table ip mini {
	set allowed {
		type ipv4_addr . ipv4_addr . inet_service
		flags timeout
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
		ip saddr . ip daddr . tcp dport @allowed accept
		ip daddr . ip saddr . tcp sport @allowed accept
	}
}
`

// nft hands commands to the nft program; it does all of them or none.
func nft(commands string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(commands)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, out)
	}
	return nil
}

// element turns a grant into "device . service . port". It accepts nothing
// but addresses and a number, so a name cannot smuggle in another command.
func element(g Grant) (string, error) {
	host, port, err := net.SplitHostPort(g.Service)
	if err != nil {
		return "", err
	}
	dev, svc := net.ParseIP(g.Device).To4(), net.ParseIP(host).To4()
	p, err := net.LookupPort("tcp", port)
	if dev == nil || svc == nil || err != nil {
		return "", fmt.Errorf("%s -> %s: want addresses such as 10.1.0.2 and 10.2.0.2:8000", g.Device, g.Service)
	}
	return fmt.Sprintf("%s . %s . %d", dev, svc, p), nil
}

func (firewall) Open(g Grant, left time.Duration) error {
	e, err := element(g)
	if err != nil {
		return err
	}
	return nft(fmt.Sprintf("add element ip mini allowed { %s timeout %ds }", e, int(left.Seconds())+1))
}

func (firewall) Close(g Grant) error {
	e, err := element(g)
	if err != nil {
		return err
	}
	// Adding first makes the delete work even if the kernel's own timer was faster.
	return nft(fmt.Sprintf("add element ip mini allowed { %s }\ndelete element ip mini allowed { %s }", e, e))
}
