package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Door is the only part that touches the network. Everything else stays the
// same when the pretend door is replaced by a real firewall.
type Door interface {
	Open(g Grant, left time.Duration) error
	Close(g Grant) error
}

// pretendDoor only prints.
type pretendDoor struct{}

func (pretendDoor) Open(g Grant, left time.Duration) error {
	fmt.Printf("OPEN   %s -> %s for %s\n", g.Device, g.Service, left.Round(time.Second))
	return nil
}

func (pretendDoor) Close(g Grant) error {
	fmt.Printf("CLOSE  %s -> %s\n", g.Device, g.Service)
	return nil
}

type openGrant struct {
	Grant
	until time.Time // on this machine's stopwatch
}

type Gateway struct {
	url            string
	pub            ed25519.PublicKey
	door           Door
	open           map[string]openGrant
	opened, closed []string // not yet told to the server
}

// Tick closes every door whose time is up. It needs no server.
func (g *Gateway) Tick() {
	for id, o := range g.open {
		if time.Now().Before(o.until) {
			continue
		}
		g.shut(id)
	}
}

func (g *Gateway) shut(id string) {
	if o, ok := g.open[id]; ok {
		if err := g.door.Close(o.Grant); err != nil {
			fmt.Println("could not close, trying again:", err)
			return // not confirmed
		}
		delete(g.open, id)
	}
	g.closed = append(g.closed, id)
}

// Sync tells the server what was done and applies its answer.
func (g *Gateway) Sync() error {
	ask := Ask{Nonce: rand.Text(), Opened: g.opened, Closed: g.closed}
	body, _ := json.Marshal(ask)
	asked := time.Now() // before the question leaves: a slow network must not add time
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(g.url+"/sync", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var l Letter
	if err := json.NewDecoder(resp.Body).Decode(&l); err != nil {
		return err
	}
	var a Answer
	if err := open(g.pub, l, &a); err != nil {
		return err
	}
	if a.Nonce != ask.Nonce {
		return errors.New("this is an old answer, sent again")
	}
	g.opened, g.closed = nil, nil // the server has them now
	for _, id := range a.Close {
		g.shut(id)
	}
	for _, gr := range a.Open {
		if _, ok := g.open[gr.ID]; ok {
			continue
		}
		left := gr.Ends.Sub(a.Now) // both times are the server's
		if err := g.door.Open(gr, left); err != nil {
			fmt.Println("could not open:", err)
			continue
		}
		g.open[gr.ID] = openGrant{Grant: gr, until: asked.Add(left)}
		g.opened = append(g.opened, gr.ID)
	}
	return nil
}
