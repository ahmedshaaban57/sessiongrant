# 14. Build a small one yourself, from zero

This chapter needs no knowledge of the project. You write five small files, about 400 lines, and end with a working
SessionGrant in miniature: a server that decides, a gateway that opens and closes, and the difference between the two on the
screen. [Chapter 15](15-build-the-real-one.md) then goes from here to the real program, file by file.

The finished files are in [`examples/mini`](../../../examples/mini). Type them yourself first; compare after.

## What you need

1. **Go**, the language. Open <https://go.dev/dl/>, download the file for your system, run it, keep pressing **Next**.
2. A plain text editor. Notepad is enough.
3. A terminal. On Windows: press the Windows key, type `powershell`, press Enter.

Check that Go is there. It should print a line that starts with `go version`:

```text
go version
```

Make a folder and tell Go that a program starts here:

```text
mkdir mini
cd mini
go mod init mini
```

The last command wrote a small file, `go.mod`. It holds the program's name. All files below go into this folder.

## Just enough Go to read this

| You see | It means |
|---|---|
| `package main` | These files together are one program |
| `import (...)` | Ready-made parts that come with Go |
| `type Grant struct { ... }` | A form with named boxes. Each box has a kind: text (`string`), yes or no (`bool`), a moment (`time.Time`) |
| `func name(a string) error` | A piece of work with a name. It takes `a` and gives back an error, or `nil` for "no problem" |
| `if err != nil { return err }` | If something went wrong, stop and tell whoever asked |
| `map[string]*record` | A cupboard: give it a name, get the record |
| `:=` | Make a new variable and put this in it |
| `func (s *Server) give(...)` | This work belongs to the server and may use what the server holds |

## Step 1: a permission nobody can forge

**The problem.** The gateway will open doors because a message says so. Anyone on the network could write such a message.

**The answer.** A signature. The server has a secret key and the gateway has its public half. What the secret key signed, the
public half can check, and nobody without the secret key can make.

Save this as `grant.go`:

```go
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"
)

// Grant is one permission: this device may open this service until then.
type Grant struct {
	ID      string
	Device  string
	Service string
	Ends    time.Time
}

// Letter is anything the server says, with its signature.
type Letter struct {
	Body []byte
	Sig  []byte
}

func seal(key ed25519.PrivateKey, v any) (Letter, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return Letter{}, err
	}
	return Letter{Body: body, Sig: ed25519.Sign(key, body)}, nil
}

func open(pub ed25519.PublicKey, l Letter, v any) error {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, l.Body, l.Sig) {
		return errors.New("this was not signed by our server")
	}
	return json.Unmarshal(l.Body, v)
}
```

Read it from the top:

- **`Grant`** is the permission: who (`Device`), where to (`Service`), until when (`Ends`). It has an end from the first line.
  A permission without an end cannot even be written down here.
- **`Letter`** is an envelope: the text, and the signature over exactly that text.
- **`seal`** turns anything into text (`json.Marshal`) and signs it.
- **`open`** checks first and reads afterwards. The order matters: text from a stranger is not looked at.

*Try it in your head:* change one letter of `Body` on the way. `ed25519.Verify` says no, and nothing opens.

## Step 2: the server, which decides

**The idea that makes this project different** is in this file: what a person **decided** and what the gateway **confirmed** are
two different boxes.

Save this as `server.go`:

```go
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// record is what the server knows about one grant. Decided and confirmed are
// kept apart: that is the whole idea of the project.
type record struct {
	Grant
	Revoked bool // decided by a person
	Opened  bool // confirmed by the gateway
	Closed  bool // confirmed by the gateway
}

type Server struct {
	key  ed25519.PrivateKey
	mu   sync.Mutex
	all  map[string]*record
	next int
}

// Ask is what the gateway sends: a one-time number, and what it has done.
type Ask struct {
	Nonce          string
	Opened, Closed []string
}

// Answer is what the server signs: everything that should be open now.
type Answer struct {
	Nonce string
	Now   time.Time
	Open  []Grant
	Close []string
}

func (s *Server) status(r *record, now time.Time) string {
	switch {
	case r.Closed:
		return "CLOSED (gateway confirmed)"
	case r.Revoked:
		return "REVOKE PENDING (gateway has not confirmed yet)"
	case !now.Before(r.Ends):
		return "TIME IS UP (gateway has not confirmed yet)"
	case r.Opened:
		return "OPEN (gateway confirmed)"
	}
	return "PENDING (gateway has not confirmed yet)"
}

func (s *Server) give(w http.ResponseWriter, r *http.Request) {
	d, err := time.ParseDuration(r.FormValue("for"))
	if err != nil || d <= 0 {
		http.Error(w, "for must be a time such as 30s or 2h", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	g := Grant{ID: fmt.Sprintf("g%d", s.next), Device: r.FormValue("device"), Service: r.FormValue("service"), Ends: time.Now().Add(d)}
	s.all[g.ID] = &record{Grant: g}
	fmt.Fprintln(w, g.ID)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.all[r.FormValue("id")]
	if rec == nil {
		http.Error(w, "no such grant", http.StatusNotFound)
		return
	}
	rec.Revoked = true
	fmt.Fprintln(w, s.status(rec, time.Now()))
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 1; i <= s.next; i++ {
		rec := s.all[fmt.Sprintf("g%d", i)]
		fmt.Fprintf(w, "%s  %s -> %s  %s\n", rec.ID, rec.Device, rec.Service, s.status(rec, time.Now()))
	}
}

func (s *Server) sync(w http.ResponseWriter, r *http.Request) {
	var ask Ask
	if err := json.NewDecoder(r.Body).Decode(&ask); err != nil {
		http.Error(w, "bad question", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ask.Opened {
		if rec := s.all[id]; rec != nil {
			rec.Opened = true
		}
	}
	for _, id := range ask.Closed {
		if rec := s.all[id]; rec != nil {
			rec.Closed = true
		}
	}
	a := Answer{Nonce: ask.Nonce, Now: time.Now()}
	for _, rec := range s.all {
		switch {
		case rec.Closed:
		case rec.Revoked || !a.Now.Before(rec.Ends):
			a.Close = append(a.Close, rec.ID)
		default:
			a.Open = append(a.Open, rec.Grant)
		}
	}
	l, err := seal(s.key, a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(l)
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /give", s.give)
	mux.HandleFunc("POST /revoke", s.revoke)
	mux.HandleFunc("GET /list", s.list)
	mux.HandleFunc("POST /sync", s.sync)
	return mux
}
```

- **`record`** adds three yes/no boxes to a grant. `Revoked` is set by a person. `Opened` and `Closed` are set only by the
  gateway's own words.
- **`status`** turns the boxes into a sentence. Look at the order: *confirmed closed* comes first, and *revoked* without a
  confirmation says **REVOKE PENDING**. The program never writes "closed" because somebody pressed a button.
- **`give`** and **`revoke`** are what a person uses. `s.mu.Lock()` makes requests wait in line, so two at once cannot spoil the
  records.
- **`sync`** is what the gateway uses. It does two things in one visit: it writes down what the gateway did, and answers with
  everything that should be open or closed now. It sends the *whole* list each time, not only the news. A lost message then
  does no harm: the next one says everything again.
- **`Nonce`** is a number used once. It comes back inside the signed answer. Step 3 shows why.
- **`handler`** says which address runs which work.

## Step 3: the gateway, which opens and closes

Save this as `gateway.go`:

```go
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
```

- **`Door`** is a list of two things a door can do. The rest of the gateway does not know what kind of door it has. In this step it
  only prints. In step 6 it is a real firewall, and nothing else changes.
- **`Tick`** needs no server. If the server is dead or the cable is cut, access still ends on time. This is why the gateway has its
  own countdown.
- **`shut`** puts the grant on the `closed` list **only after** the door really closed. If closing failed, nothing is confirmed, and it
  tries again.
- **`Sync`** has the three most important lines:
  1. `asked := time.Now()` is **before** the question leaves. If the answer takes 5 seconds, those 5 seconds are taken from the
     access, never added to it.
  2. `a.Nonce != ask.Nonce` refuses an old answer. Somebody could have recorded yesterday's answer, signature and all, and play it
     back to open yesterday's doors. Today's number is not in it.
  3. `left := gr.Ends.Sub(a.Now)` subtracts two times from the **same** clock, the server's. The gateway's clock may be an hour wrong
     and the length is still right.

*Why `time.Now()` is safe here:* in Go it also carries a stopwatch reading, and `Before` uses the stopwatch when both sides have
one. Setting the computer's clock back does not give more time.

## Step 4: the front door of the program

Save this as `main.go`. It uses `rules`, `nft` and `firewall` from step 6, so save both files before you build.

```go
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
```

One program, two roles, chosen by the word after its name. The server makes a new key pair at each start and prints the public
half. You carry it to the gateway by hand. That is on purpose: if the gateway simply asked the network for the key, an attacker
could answer.

## Step 5: run it

First save `firewall.go` from step 6 (it is needed to build, not to run). Then, on Windows:

```text
go build -o mini.exe .
.\mini.exe server
```

On Linux or macOS it is `go build -o mini .` and `./mini server`. It prints a line with a long key. Leave this window open.

Open a **second** terminal in the same folder. Copy the key from the first:

```text
.\mini.exe gateway THE_KEY
```

Open a **third** one. You are the administrator now. (`curl.exe` comes with Windows; elsewhere it is `curl`.)

```text
curl.exe -d device=laptop -d service=files:443 -d for=1m http://127.0.0.1:9000/give
curl.exe http://127.0.0.1:9000/list
```

The first prints `g1`. The gateway's window prints `OPEN   laptop -> files:443 for 1m0s` (or 59s). The list, a moment later:

```text
g1  laptop -> files:443  OPEN (gateway confirmed)
```

Now break it. These three are the reason the project exists:

| Do this | You see | Why |
|---|---|---|
| Give 20 seconds, then close the **server** window | The gateway complains that it cannot reach the server, and still prints `CLOSE` on time | The countdown is its own |
| Stop the **gateway** (Ctrl+C) while a grant is open, then `curl.exe -d id=g2 http://127.0.0.1:9000/revoke` | `REVOKE PENDING (gateway has not confirmed yet)`, and it stays | Nobody confirmed. Saying "closed" would be a lie |
| Start the gateway with the same key again | A moment later: `CLOSED (gateway confirmed)` | It got the list, had nothing open, and said so |

(Use the number that `give` printed. After a new start of the server the numbers and the key are new.)

## Step 6: a real door

Up to here the door is printed text. On Linux the kernel has a firewall, **nftables**, and the program `nft` gives it orders. Save this as
`firewall.go`:

```go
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
```

- **`rules`** makes a table with a list (`set allowed`) and a chain. `hook forward` means: look at each packet that passes *through*
  this machine. `policy drop` means: whatever is not allowed is thrown away. So a mistake closes doors, it does not open them.
- The first rule lets a packet pass if *sender, receiver and port* together are on the list. The second lets the answers back.
- **`timeout`** in `Open`: the kernel removes the entry by itself. Even if our program crashes, the door closes.
- **There is no rule "let running connections go on".** Most firewalls have one. Here each packet is checked against the list, so a
  running connection is cut in the moment of the revoke.
- **`element`** accepts only addresses and a number. Without this check, a "device" called `10.1.0.2 }; flush ruleset` would be an
  order to the firewall. Text from outside is never glued into a command unchecked.

You need Linux with `nft` and `ip`. The script [`try.sh`](../../../examples/mini/try.sh) builds three pretend machines inside yours (a
laptop, a gateway and a service), tries real connections, and removes them again:

```text
sudo ./try.sh
```

```text
PASS  nobody gave access: closed
PASS  access for an hour: open
REVOKE PENDING (gateway has not confirmed yet)
g1  10.1.0.2 -> 10.2.0.2:8000  CLOSED (gateway confirmed)
PASS  revoked: closed
PASS  access for 6 seconds: open
the server is dead now
PASS  the time ended without a server: closed
```

## Step 7: a test, so that it stays true

A test is a small program that uses yours and complains if the answer is wrong. They are in
[`mini_test.go`](../../../examples/mini/mini_test.go). Copy the file into your folder and run:

```text
go test .
```

It prints `ok`. Now spoil the program on purpose: in `gateway.go`, write `if false {` in place of
`if a.Nonce != ask.Nonce {`. Run the test again: it fails with `yesterday's answer`. Put the line back. A test that cannot fail proves nothing, so always see it fail once.

## What the small one lacks

It is honest, but it is not safe to use. Each gap is a part of the real program:

| Missing | What would happen | In the real program |
|---|---|---|
| Anybody may call `/give` | Everyone is an administrator | People, tokens, company sign-in, `internal/controller`, `internal/oidcauth` |
| Everything is in memory | A restart forgets it all | SQLite, `internal/store` |
| Messages travel in the open | They can be read | HTTPS with a pinned certificate, `internal/tlsutil` |
| A device is just an IP address | It can be imitated | WireGuard: an address belongs to a key, `internal/enforce` |
| Anybody may call `/sync` and say "closed" | False confirmations | A token for each gateway |
| A gateway that restarts forgets what it opened | It confirms "closed" without looking | It looks into the kernel first, `internal/agent` |
| Two grants for the same door | Ending one closes both | The real one counts who still needs the door |
| No log | Nobody knows who did what | A signed log that shows changes |
| No page | Only commands | `internal/httpapi/console` |

Next: [15. Build the real one, file by file](15-build-the-real-one.md)
