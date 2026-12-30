# ١٤. ابنِ نسخة صغيرة بإيدك من الصفر

الفصل ده مش محتاج أي معرفة بالمشروع. هتكتب خمس ملفات صغيرين، حوالي 400 سطر، وفي الآخر هيبقى عندك SessionGrant مصغّر شغال بجد: سيرفر بيقرر، وبوّاب بيفتح ويقفل، والفرق بين الاتنين باين قدامك. وبعده [الفصل ١٥](15-build-the-real-one.md) بياخدك من هنا للبرنامج الحقيقي، ملف ملف.

الملفات الجاهزة موجودة في [`examples/mini`](../../../examples/mini). اكتبهم انت الأول، وبعدين قارن.

## محتاج إيه

1. لغة **Go**. افتح <https://go.dev/dl/>، ونزّل الملف بتاع جهازك، وشغّله، ودوس **Next** لحد الآخر.
2. أي برنامج كتابة. Notepad كفاية.
3. شاشة أوامر. على ويندوز: دوس زرار ويندوز، اكتب `powershell`، ودوس Enter.

اتأكد إن Go نزلت. المفروض يطلع سطر أوله `go version`:

```text
go version
```

اعمل فولدر، وقول لـ Go إن فيه برنامج هيبدأ هنا:

```text
mkdir mini
cd mini
go mod init mini
```

آخر أمر كتب ملف صغير اسمه `go.mod` فيه اسم البرنامج. كل الملفات اللي جاية هتتحط في الفولدر ده.

## اللي محتاجه من Go عشان تقرا الكود

| هتشوف | معناه |
|---|---|
| `package main` | الملفات دي كلها برنامج واحد |
| `import (...)` | أجزاء جاهزة بتيجي مع Go |
| `type Grant struct { ... }` | استمارة فيها خانات بأسماء. كل خانة ليها نوع: كلام (`string`)، أو آه/لأ (`bool`)، أو لحظة زمن (`time.Time`) |
| `func name(a string) error` | شغلانة ليها اسم. بتاخد `a` وبترجّع خطأ، أو `nil` يعني "مفيش مشكلة" |
| `if err != nil { return err }` | لو حصلت مشكلة، اقف وقول للي طلب |
| `map[string]*record` | دولاب: تديله اسم، يديك السجل بتاعه |
| `:=` | اعمل متغير جديد وحط فيه ده |
| `func (s *Server) give(...)` | الشغلانة دي بتاعة السيرفر، وتقدر تستخدم اللي معاه |

## الخطوة ١: صلاحية محدش يقدر يزوّرها

**المشكلة:** البوّاب هيفتح باب عشان رسالة قالت له كده. وأي حد على الشبكة يقدر يكتب رسالة.

**الحل:** توقيع. السيرفر معاه مفتاح سري، والبوّاب معاه النص العلني بتاعه. اللي المفتاح السري وقّعه، النص العلني يقدر يتأكد منه، ومحدش من غير المفتاح السري يقدر يعمل زيه.

احفظ ده باسم `grant.go`:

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

اقراه من فوق:

- **`Grant`** هي الصلاحية: مين (`Device`)، ورايح فين (`Service`)، ولحد إمتى (`Ends`). ليها نهاية من أول سطر. صلاحية من غير نهاية مالهاش مكان تتكتب فيه أصلًا.
- **`Letter`** زي الظرف: الكلام، والتوقيع على الكلام ده بالظبط.
- **`seal`** بتحوّل أي حاجة لنص (`json.Marshal`) وتوقّعه.
- **`open`** بتتأكد الأول، وبعدين تقرا. الترتيب مهم: كلام من حد غريب مابنبصش فيه.

*جرّبها في دماغك:* حد غيّر حرف واحد من `Body` في السكة. `ed25519.Verify` هتقول لأ، ومفيش باب هيتفتح.

## الخطوة ٢: السيرفر، اللي بيقرر

**الفكرة اللي بتميّز المشروع** في الملف ده: اللي بني آدم **قرره** واللي البوّاب **أكّده** خانتين مختلفتين.

احفظ ده باسم `server.go`:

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

- **`record`** بيزوّد على الصلاحية تلات خانات آه/لأ. `Revoked` بيحطها بني آدم. `Opened` و`Closed` مابيتحطوش غير بكلام البوّاب نفسه.
- **`status`** بتحوّل الخانات لجملة. بص على الترتيب: *اتأكد إنه اتقفل* الأول، و*اتلغى* من غير تأكيد بتقول **REVOKE PENDING**. البرنامج عمره ما يكتب "اتقفل" عشان حد داس زرار.
- **`give` و`revoke`** للبني آدم. و`s.mu.Lock()` بتخلي الطلبات تقف طابور، عشان اتنين في نفس اللحظة مايبوّظوش السجلات.
- **`sync`** للبوّاب. بتعمل حاجتين في زيارة واحدة: بتكتب اللي البوّاب عمله، وبترد بكل اللي المفروض يبقى مفتوح أو مقفول دلوقتي. بتبعت القايمة *كلها* كل مرة، مش الجديد بس. فلو رسالة ضاعت مفيش ضرر، اللي بعدها هتقول كل حاجة تاني.
- **`Nonce`** رقم بيتستخدم مرة واحدة، وبيرجع جوه الرد الموقّع. الخطوة ٣ هتوريك ليه.
- **`handler`** بتقول كل عنوان بيشغّل أنهي شغلانة.

## الخطوة ٣: البوّاب، اللي بيفتح ويقفل

احفظ ده باسم `gateway.go`:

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

- **`Door`** قايمة بحاجتين الباب يقدر يعملهم. باقي البوّاب مايعرفش نوع الباب إيه. هنا بيطبع كلام بس. وفي الخطوة ٦ هيبقى جدار حماية حقيقي، ومفيش حاجة تانية هتتغير.
- **`Tick`** مش محتاجة سيرفر. لو السيرفر مات أو السلك اتقطع، الصلاحية برضه بتخلص في معادها. عشان كده البوّاب عنده عدّاد لوحده.
- **`shut`** بتحط الصلاحية في قايمة `closed` **بس بعد** ما الباب يتقفل فعلًا. لو القفل فشل، مفيش تأكيد، وبيحاول تاني.
- **`Sync`** فيها أهم تلات سطور:
  1. ‏`asked := time.Now()` **قبل** ما السؤال يخرج. لو الرد أخد 5 ثواني، الـ 5 ثواني دول بيتخصموا من الصلاحية، مش بيتزوّدوا عليها.
  2. ‏`a.Nonce != ask.Nonce` بترفض رد قديم. ممكن حد يكون سجّل رد امبارح بتوقيعه، ويعيده النهارده عشان يفتح أبواب امبارح. رقم النهارده مش موجود فيه.
  3. ‏`left := gr.Ends.Sub(a.Now)` بتطرح وقتين من **نفس** الساعة، ساعة السيرفر. لو ساعة البوّاب غلط بساعة كاملة، المدة برضه صح.

*ليه `time.Now()` أمان هنا؟* في Go بتشيل معاها كمان قراءة ستوب ووتش، و`Before` بتستخدمها لو موجودة في الناحيتين. يعني اللي يرجّع ساعة الجهاز لورا مش هياخد وقت زيادة.

## الخطوة ٤: باب البرنامج نفسه

احفظ ده باسم `main.go`. بيستخدم `rules` و`nft` و`firewall` من الخطوة ٦، فاحفظ الملفين قبل ما تبني.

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

برنامج واحد بدورين، بتختار بالكلمة اللي بعد اسمه. السيرفر بيعمل مفتاح جديد كل مرة يشتغل، وبيطبع النص العلني، وانت بتنقله للبوّاب بإيدك. ده مقصود: لو البوّاب سأل الشبكة عن المفتاح، المهاجم يقدر يرد هو.

## الخطوة ٥: شغّله

الأول احفظ `firewall.go` من الخطوة ٦ (محتاجينه للبناء، مش للتشغيل). وبعدين على ويندوز:

```text
go build -o mini.exe .
.\mini.exe server
```

على Linux أو macOS بيبقوا `go build -o mini .` و`./mini server`. هيطبع سطر فيه مفتاح طويل. سيب الشاشة دي مفتوحة.

افتح شاشة أوامر **تانية** في نفس الفولدر، وانسخ المفتاح من الأولى:

```text
.\mini.exe gateway THE_KEY
```

وافتح **تالتة**. انت دلوقتي المدير. (`curl.exe` موجود في ويندوز، وعلى غيره اسمه `curl`.)

```text
curl.exe -d device=laptop -d service=files:443 -d for=1m http://127.0.0.1:9000/give
curl.exe http://127.0.0.1:9000/list
```

الأول هيطبع `g1`. وشاشة البوّاب هتطبع `OPEN   laptop -> files:443 for 1m0s` (أو 59s). والقايمة بعد لحظة:

```text
g1  laptop -> files:443  OPEN (gateway confirmed)
```

دلوقتي بوّظه. التلاتة دول هما سبب وجود المشروع:

| اعمل كده | هتشوف | ليه |
|---|---|---|
| ادّي 20 ثانية، واقفل شاشة **السيرفر** | البوّاب بيشتكي إنه مش واصل للسيرفر، وبرضه بيطبع `CLOSE` في المعاد | العدّاد بتاعه هو |
| وقّف **البوّاب** (Ctrl+C) والصلاحية مفتوحة، وبعدين `curl.exe -d id=g2 http://127.0.0.1:9000/revoke` | ‏`REVOKE PENDING (gateway has not confirmed yet)`، وبتفضل كده | محدش أكّد. لو قال "اتقفل" يبقى بيكدب |
| شغّل البوّاب تاني بنفس المفتاح | بعد لحظة: `CLOSED (gateway confirmed)` | أخد القايمة، ومفيش عنده حاجة مفتوحة، وقال كده |

(استخدم الرقم اللي `give` طبعه. ولو شغّلت السيرفر من جديد، الأرقام والمفتاح بيبقوا جداد.)

## الخطوة ٦: باب حقيقي

لحد هنا الباب كلام مطبوع. في Linux الـ kernel فيه جدار حماية اسمه **nftables**، وبرنامج `nft` بيديله الأوامر. احفظ ده باسم `firewall.go`:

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

- **`rules`** بتعمل جدول فيه قايمة (`set allowed`) وسلسلة قواعد. `hook forward` يعني: بص على كل packet *معدّي* من الجهاز ده. و`policy drop` يعني: أي حاجة مش مسموحة تترمي. فالغلطة بتقفل أبواب، مش بتفتحها.
- أول قاعدة بتعدّي الـ packet لو *الراسل والمستقبل والـ port* مع بعض موجودين في القايمة. والتانية بترجّع الردود.
- **`timeout`** في `Open`: الـ kernel بيشيل السطر لوحده. حتى لو برنامجنا وقع، الباب بيتقفل.
- **مفيش قاعدة "سيب الاتصالات الشغالة تكمّل".** أغلب جدران الحماية فيها القاعدة دي. هنا كل packet بيتقارن بالقايمة، فالاتصال الشغال بيتقطع في لحظة الإلغاء.
- **`element`** مابتقبلش غير عناوين ورقم. من غير الفحص ده، "جهاز" اسمه `10.1.0.2 }; flush ruleset` هيبقى أمر لجدار الحماية. عمرنا ما نلزق كلام جاي من بره في أمر من غير ما نفحصه.

محتاج Linux فيه `nft` و`ip`. ملف [`try.sh`](../../../examples/mini/try.sh) بيعمل تلات أجهزة تمثيلية جوه جهازك (لابتوب وبوّاب وخدمة)، ويجرّب اتصالات حقيقية، ويشيلهم:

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

## الخطوة ٧: اختبار، عشان يفضل صح

الاختبار برنامج صغير بيستخدم برنامجك ويشتكي لو الرد غلط. موجودين في [`mini_test.go`](../../../examples/mini/mini_test.go). انسخ الملف في الفولدر بتاعك وشغّل:

```text
go test .
```

هيطبع `ok`. دلوقتي بوّظ البرنامج بقصد: في `gateway.go` اكتب `if false {` مكان `if a.Nonce != ask.Nonce {`، وشغّل الاختبار تاني. هيفشل ويقول `yesterday's answer`. رجّع السطر. الاختبار اللي مابيعرفش يفشل مابيثبتش حاجة، فلازم تشوفه بيفشل مرة.

## النسخة الصغيرة ناقصها إيه

هي صادقة، بس مش أمان للاستخدام. وكل حاجة ناقصة هي جزء من البرنامج الحقيقي:

| ناقص | هيحصل إيه | في البرنامج الحقيقي |
|---|---|---|
| أي حد يقدر ينادي `/give` | كل الناس مديرين | ناس وtokens ودخول بحساب الشركة: `internal/controller` و`internal/oidcauth` |
| كل حاجة في الذاكرة | لو قفل ينسى كل حاجة | ‏SQLite: `internal/store` |
| الرسايل ماشية مكشوفة | حد يقدر يقراها | ‏HTTPS بشهادة متثبتة: `internal/tlsutil` |
| الجهاز مجرد عنوان IP | حد يقدر يقلّده | ‏WireGuard: العنوان مربوط بمفتاح: `internal/enforce` |
| أي حد يقدر ينادي `/sync` ويقول "اتقفل" | تأكيدات كدب | ‏token لكل بوّاب |
| بوّاب اتقفل وفتح بينسى هو فتح إيه | بيأكّد "اتقفل" من غير ما يبص | بيبص في الـ kernel الأول: `internal/agent` |
| صلاحيتين لنفس الباب | لو واحدة خلصت، الاتنين بيتقفلوا | الحقيقي بيعدّ مين لسه محتاج الباب |
| مفيش سجل | محدش يعرف مين عمل إيه | سجل موقّع بيبيّن أي تغيير |
| مفيش صفحة | أوامر بس | ‏`internal/httpapi/console` |

اللي بعده: [١٥. ابنِ الحقيقي، ملف ملف](15-build-the-real-one.md)
