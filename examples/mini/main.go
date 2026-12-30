package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "server" {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		s := &Server{key: key, all: map[string]*record{}}
		fmt.Println("start the gateway with:  ./mini gateway", hex.EncodeToString(pub))
		fmt.Println(http.ListenAndServe("127.0.0.1:9000", s.handler()))
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "gateway" {
		pub, err := hex.DecodeString(os.Args[2])
		if err != nil {
			panic(err)
		}
		g := &Gateway{url: "http://127.0.0.1:9000", pub: pub, door: pretendDoor{}, open: map[string]openGrant{}}
		if len(os.Args) == 4 && os.Args[3] == "firewall" {
			if err := nft(rules); err != nil {
				panic(err)
			}
			g.door = firewall{}
		}
		for {
			g.Tick()
			if err := g.Sync(); err != nil {
				fmt.Println("server not reached:", err)
			}
			time.Sleep(time.Second)
		}
	}
	fmt.Println("usage: mini server | mini gateway KEY [firewall]")
}
