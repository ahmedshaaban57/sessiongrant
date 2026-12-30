# ١٥. ابنِ البرنامج الحقيقي، ملف ملف

الفصل ده للي عمل [النسخة الصغيرة](14-build-a-small-one.md) وعايز يعيد المشروع كله. فيه تسع مراحل بالترتيب اللي ينفع يتبني بيه: كل مرحلة بتستخدم اللي قبلها بس. وفي آخر كل مرحلة أمر يقولك هي شغالة ولا لأ.

**تمشي إزاي:** افتح الملف من المشروع جنب الشرح. أول سطور في كل ملف وفوق كل function بتقول بتعمل إيه وليه (بالإنجليزي). اكتبه بإيدك، وشغّل الأمر، وبعدين ادخل على اللي بعده. الاختبارات (الملفات اللي آخرها `_test.go`) انسخها زي ما هي: هي اللي بتقولك إنك صح.

## التجهيز

```text
git clone https://github.com/ahmedshaaban57/sessiongrant
cd sessiongrant
go build ./...
```

لو آخر أمر ماطبعش حاجة، يبقى كل حاجة تمام. وعشان تبني من الصفر في فولدر تاني، انسخ `go.mod` و`go.sum` الأول: فيهم أسماء المكتبات وأرقام نسخها.

## الصورة في سطر

`policy` (الكلام) ← `store` (الذاكرة) ← `controller` (القرار) ← `agent` + `enforce` (الباب) ← `httpapi` (الصفحة) ← `cmd/pacp` (البرنامج)

## المرحلة ١: الوقت والاسم

كل حاجة هنا ماشية على الوقت. والاختبارات مش هتستنى ساعتين، فالبرنامج عمره ما يسأل الجهاز عن الوقت على طول. بيسأل **ساعة**، والاختبار بيديله ساعة يقدر يلفّها بإيده.

| الملف | فيه إيه |
|---|---|
| [`internal/clock/clock.go`](../../../internal/clock/clock.go) | ‏`Real` للاستخدام العادي، و`Fake` للاختبارات، و`Monotonic`: ستوب ووتش محدش يقدر يرجّعه |
| [`internal/brand/brand.go`](../../../internal/brand/brand.go) | اسم المنتج، في مكان واحد بس |

**اتأكد:**

```text
go build ./internal/clock ./internal/brand
```

## المرحلة ٢: الرسايل بين السيرفر والبوّاب

اتفق على الكلام قبل ما تكتب أي طرف. دي الخطوة ١ من النسخة الصغيرة بعد ما كبرت: صلاحية موقّعة، و**snapshot** موقّعة (القايمة كلها)، وأنواع التقارير اللي البوّاب يقدر يبعتها.

| الملف | فيه إيه |
|---|---|
| [`internal/policy/policy.go`](../../../internal/policy/policy.go) | ‏`GrantSpec` و`Snapshot` و`Report`، و`Sign` و`Verify` و`SignSnapshot` و`VerifySnapshot` |
| [`internal/svcaddr/svcaddr.go`](../../../internal/svcaddr/svcaddr.go) | بيقرا عنوان خدمة زي `10.20.0.15:443` أو `[fd00::1]:53/udp`، ويرفض أي حاجة تانية |

**قلب المرحلة:**

```go
// Sign signs spec with the controller's private key.
func Sign(priv ed25519.PrivateKey, spec GrantSpec) (SignedGrant, error) {
	msg, err := spec.canonical()
	if err != nil {
		return SignedGrant{}, err
	}
	return SignedGrant{Spec: spec, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}, nil
}
```

نفس حركتين `seal` في النسخة الصغيرة: حوّلها لنص، ووقّع النص. و`canonical` بتضمن إن الطرفين يطلع عندهم نفس النص بالحرف، والأوقات بـ UTC. حرف واحد مختلف والتوقيع مش هيركب.

**اتأكد:**

```text
go test ./internal/policy ./internal/svcaddr
```

## المرحلة ٣: الذاكرة

قاعدة بيانات في ملف واحد. وفيه قاعدتين عايشين **جوه** قاعدة البيانات نفسها، فحتى غلطة في الكود بتاعنا ماتقدرش تكسرهم: التاريخ مابيتعدّلش، والحاجات اللي لازم تحصل مع بعض بتحصل مع بعض.

| الملف | فيه إيه |
|---|---|
| [`internal/store/store.go`](../../../internal/store/store.go) | كل الجداول، وfunction صغيرة لكل سؤال أو تغيير |
| [`internal/store/remove.go`](../../../internal/store/remove.go) | إزالة خدمة أو بوّاب من غير ما تاريخهم يضيع |
| [`internal/store/auth.go`](../../../internal/store/auth.go) | الدخول: الهويات والجلسات والدخول اللي لسه ماكملش |
| [`internal/store/auditchain.go`](../../../internal/store/auditchain.go) | السلسلة الموقّعة على السجل، وفحصها |
| [`internal/store/backup.go`](../../../internal/store/backup.go) | نسخة نضيفة من قاعدة البيانات وهي شغالة |

**قلب المرحلة:**

```sql
CREATE TRIGGER IF NOT EXISTS grants_append_only_delete BEFORE DELETE ON grants
BEGIN SELECT RAISE(ABORT, 'a grant is never edited or deleted: revocation is a separate row'); END;
```

```go
func (s *Store) InTx(ctx context.Context, fn func(tx *Tx) error) error {
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer t.Rollback()
	if err := fn(&Tx{tx: t, s: s}); err != nil {
		return err
	}
	return t.Commit()
}
```

```go
func auditHash(prev, raw []byte) []byte {
	h := sha256.New()
	h.Write([]byte("pacp audit event v1\n"))
	h.Write(prev)
	h.Write(raw)
	return h.Sum(nil)
}
```

الأولى أمر لـ SQLite: اللي يحاول يمسح صلاحية بياخد خطأ. والتانية **transaction**: ‏`fn` بتعمل كذا كتابة، ولو واحدة فشلت `Rollback` بترجّعهم كلهم، و`Commit` بس اللي بتخليهم حقيقة. فمستحيل صلاحية تبقى موجودة من غير سطرها في السجل. والتالتة بتخلي السجل **سلسلة**: `prev` بصمة السطر اللي قبله، وبتدخل في بصمة السطر ده. غيّر سطر قديم واحد، وكل البصمات اللي بعده تبقى غلط.

**اتأكد:**

```text
go test ./internal/store
```

## المرحلة ٤: المكتب اللي بيقرر

الـ controller، وده أطول جزء مفيهوش جدار حماية. بيسأل أسئلة كتير قبل ما يوقّع، وبعدين بيرد على البوّابين، وبعدين بيحسب الحالة الصادقة. اكتب أول ست ملفات بالترتيب ده، والباقي بيزوّد حواليهم الناس والبوّابين والتصليح. و Go محتاجة كل ملفات الفولدر الواحد قبل ما تقدر تبنيه.

| الملف | فيه إيه |
|---|---|
| [`internal/controller/signingkey.go`](../../../internal/controller/signingkey.go) | بيعمل ملف المفتاح السري ويقراه ويحميه |
| [`internal/controller/owner_unix.go`](../../../internal/controller/owner_unix.go) | ملف المفتاح بياخد نفس صاحب قاعدة البيانات (Linux وmacOS) |
| [`internal/controller/owner_other.go`](../../../internal/controller/owner_other.go) | نفس الاسم لويندوز، ومش بيعمل حاجة |
| [`internal/controller/tokens.go`](../../../internal/controller/tokens.go) | الـ tokens بتاعة الناس والبوّابين، وبيتخزن بصمتها بس |
| [`internal/controller/controller.go`](../../../internal/controller/controller.go) | ‏`IssueGrant` و`RevokeGrant` و`Sync` اللي بترد على البوّاب |
| [`internal/controller/status.go`](../../../internal/controller/status.go) | من اتقرر + اتأكد لجملة واحدة |
| [`internal/controller/directory.go`](../../../internal/controller/directory.go) | إضافة شخص وجهاز وخدمة، وحد بيمشي |
| [`internal/controller/requests.go`](../../../internal/controller/requests.go) | طلب وموافقة ورفض |
| [`internal/controller/gateways.go`](../../../internal/controller/gateways.go) | بوّاب جديد وملفه |
| [`internal/controller/remove.go`](../../../internal/controller/remove.go) | إزالة خدمة أو بوّاب بأمان |
| [`internal/controller/wgconfig.go`](../../../internal/controller/wgconfig.go) | بيكتب ملف WireGuard الجاهز للابتوب |
| [`internal/controller/restore.go`](../../../internal/controller/restore.go) | بعد الاسترجاع: كل صلاحية قديمة بتتقفل |
| [`internal/controller/replacekey.go`](../../../internal/controller/replacekey.go) | مفتاح توقيع جديد، خطوة خطوة، وأمان لو اتقطع في النص |

**قلب المرحلة:**

```go
	if dev.UserID != user.ID {
		return store.Grant{}, none, ErrDeviceNotOwned
	}
	if dev.RetiredAt != nil {
		return store.Grant{}, none, ErrDeviceRetired
	}
```

```go
	case s.InstalledAck != nil:
		s.Status = StatusActiveConfirmed
		s.Explanation = "agent verified and installed the grant"
	default:
		s.Status = StatusPendingAck
		s.Explanation = "recorded by controller; no enforcement agent has confirmed it yet"
	}
```

```go
		if err := insertGrantWithAudit(ctx, tx, g, grantEv); err != nil {
			return err
		}
		if err := tx.DecideRequest(ctx, r.ID, "approved", adminID, note, g.ID, now); err != nil {
			return err
		}
```

الأولى رفضين من حوالي عشرة في `prepareGrant`: اللابتوب لازم يكون بتاع نفس الشخص، ومايكونش اتسحب من الخدمة. والتانية آخر الـ `switch` الكبيرة في `status.go`. هي `status` بتاعة النسخة الصغيرة بحالات أكتر. كلمة "Active" مابتتقالش غير لو `InstalledAck` موجودة، يعني كلام البوّاب نفسه. والتالتة موافقة: الصلاحية والقرار بيتكتبوا في transaction واحدة. لو مديرين وافقوا في نفس اللحظة، `DecideRequest` بتاعة واحد فيهم بتفشل والصلاحية بتاعته بتختفي معاها.

**اتأكد:**

```text
go build ./internal/controller
```

## المرحلة ٥: البوّاب

الـ agent، والأول بباب تمثيلي. وبعدين بنمثّل أيام كاملة من الصلاحيات على ساعات وهمية، بأسلاك مقطوعة، في أقل من ثانية.

| الملف | فيه إيه |
|---|---|
| [`internal/enforce/enforce.go`](../../../internal/enforce/enforce.go) | قايمة اللي أي باب لازم يعرف يعمله (`Backend`)، والباب التمثيلي (`Simulated`) |
| [`internal/agent/agent.go`](../../../internal/agent/agent.go) | يتأكد، ويعدّ، ويقفل، ويأكّد، والـ strict mode، ويعمل إيه بعد ما يقفل ويفتح |
| [`internal/sim/link.go`](../../../internal/sim/link.go) | سلك تمثيلي الاختبار يقدر يقطعه |
| [`internal/demo/env.go`](../../../internal/demo/env.go) | شركة تمثيلية: ناس ولابتوب وخدمات وساعات |
| [`internal/demo/scenarios.go`](../../../internal/demo/scenarios.go) | قصص القبول الأربعة |
| [`internal/demo/report.go`](../../../internal/demo/report.go) | بيطبع النتيجة في جدول |

**قلب المرحلة:**

```go
		sentMono := a.clk.Monotonic()
		nonce := newNonce()
```

```go
		remaining := sg.Spec.ExpiresAt.Sub(ctrlNow)
		if life := sg.Spec.ExpiresAt.Sub(sg.Spec.IssuedAt); life < remaining {
			remaining = life
		}
```

الأولى هي `asked := time.Now()` بتاعة النسخة الصغيرة: بنقرا الستوب ووتش **قبل** ما السؤال يخرج. والتانية بتحسب الباقي من وقتين من ساعة السيرفر، وعمرها ما تخليه أطول من المدة اللي اتوقّعت. فسيرفر بيكدب في ساعته مايقدرش يمط صلاحية.

**اتأكد:**

```text
go test ./internal/agent ./internal/demo
```

## المرحلة ٦: الدخول بحساب الشركة

الشخص بيدخل عند الشركة، والشركة بتقولنا هو مين (OIDC). إحنا عمرنا ما بنشوف الباسورد. وكل كلمة بتقولها بنتأكد منها.

| الملف | فيه إيه |
|---|---|
| [`internal/oidcauth/oidcauth.go`](../../../internal/oidcauth/oidcauth.go) | الدخول بحساب الشركة (OIDC) |
| [`internal/oidcauth/oidctest/oidctest.go`](../../../internal/oidcauth/oidctest/oidctest.go) | مزوّد هوية تمثيلي بيغش لما تطلب، للاختبارات |

**قلب المرحلة:**

```go
	if idt.Nonce != l.Nonce {
		return Claims{}, ErrNonce
	}
```

الرقم اللي بيتستخدم مرة واحدة تاني، `Nonce`، زي النسخة الصغيرة: رد دخول معمول لمحاولة حد تاني بيترفض.

**اتأكد:**

```text
go test ./internal/oidcauth ./internal/controller
```

## المرحلة ٧: العنوان والصفحة

الناس والبوّابين بيوصلوا للـ controller بـ HTTPS. والصفحة HTML وCSS وJavaScript عادي متبنيين جوه البرنامج: من غير framework ومن غير خطوة بناء.

| الملف | فيه إيه |
|---|---|
| [`internal/tlsutil/tlsutil.go`](../../../internal/tlsutil/tlsutil.go) | بيعمل شهادة HTTPS ويجددها، ويخلي البوّاب يثق فيها هي بس |
| [`internal/httpapi/server.go`](../../../internal/httpapi/server.go) | قايمة العناوين، ومين يقدر يستخدم كل واحد، والردود |
| [`internal/httpapi/client.go`](../../../internal/httpapi/client.go) | ناحية البوّاب من المحادثة |
| [`internal/httpapi/session.go`](../../../internal/httpapi/session.go) | إنك تفضل داخل: الـ cookies وحمايتها |
| [`internal/httpapi/directory.go`](../../../internal/httpapi/directory.go) | عناوين الناس والأجهزة والخدمات |
| [`internal/httpapi/gateways.go`](../../../internal/httpapi/gateways.go) | عناوين البوّابين، والسجل كملف جدول |
| [`internal/httpapi/console/index.html`](../../../internal/httpapi/console/index.html) | الصفحة الفاضية |
| [`internal/httpapi/console/app.css`](../../../internal/httpapi/console/app.css) | ألوانها وترتيبها |
| [`internal/httpapi/console/app.js`](../../../internal/httpapi/console/app.js) | بيسأل السيرفر كل 3 ثواني ويرسم الرد |
| [`internal/httpapi/console/theme.js`](../../../internal/httpapi/console/theme.js) | فاتح ولا غامق، قبل أول رسمة |
| [`internal/httpapi/console/icon.svg`](../../../internal/httpapi/console/icon.svg) | الأيقونة |
| [`internal/httpapi/console/refused.html`](../../../internal/httpapi/console/refused.html) | اللي بتشوفه لو الدخول اترفض |

**قلب المرحلة:**

```go
	got := sha256.Sum256([]byte(tok))
	if subtle.ConstantTimeCompare(want, got[:]) != 1 {
		return ErrBadToken
	}
	return nil
```

```js
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
```

الأولى (من `tokens.go`) بتقارن بصمات مش tokens: لو قاعدة البيانات اتسرقت، مفيهاش token ينفع يتستخدم. و`ConstantTimeCompare` بتاخد نفس الوقت دايمًا، فمحدش يقدر يخمّن حرف حرف بستوب ووتش. والتانية أكتر سطر مستخدم في الصفحة: ممكن حد يكتب `<script>` في خانة السبب، و`esc` بتحوّل العلامات لكلام مالوش ضرر قبل ما أي حاجة تترسم.

**اتأكد:**

```text
go test ./internal/tlsutil ./internal/httpapi
```

## المرحلة ٨: الباب الحقيقي (Linux)

أطول جزء. ‏WireGuard بيثبت أنهي لابتوب بيتكلم، و nftables بيقرر اللابتوب ده يوصل لإيه. اقرا `firewall.go` بتاع النسخة الصغيرة تاني الأول: ‏`write` بتبني نفس الجدول، بأنواع عناوين أكتر، وعن طريق مكتبة بدل برنامج `nft`.

| الملف | فيه إيه |
|---|---|
| [`internal/enforce/wireguard_linux.go`](../../../internal/enforce/wireguard_linux.go) | الـ peers، وجدول الحماية، وتصليحه لو برنامج تاني غيّره، وقراءته تاني من الـ kernel |
| [`internal/wglab/wglab.go`](../../../internal/wglab/wglab.go) | شبكة اختبار جوه جهاز واحد: بوّاب وخدمات ولابتوبات |

**قلب المرحلة:**

```text
from outside the tunnel, to a protected service        drop
from the tunnel, (laptop, service, port) on the list   accept
from the tunnel, anything else                         drop
to the tunnel, not an answer                           drop
```

القواعد الأربعة اللي `write` بتركّبهم، لـ IPv4 وIPv6 وTCP وUDP. الأخيرة اتزوّدت بعد اختبار هجوم: من غيرها، خدمة اتخترقت كانت تقدر تكلم اللابتوب.

**اتأكد:**

```text
sudo go test ./internal/enforce
```

## المرحلة ٩: برنامج واحد

دلوقتي ركّب الأجزاء مع بعض: أول كلمة بعد `pacp` بتختار الدور.

| الملف | فيه إيه |
|---|---|
| [`cmd/pacp/main.go`](../../../cmd/pacp/main.go) | بيقرا أول كلمة، ويشغّل الأمر، ويطبع المساعدة |
| [`cmd/pacp/live.go`](../../../cmd/pacp/live.go) | ‏`seed` و`serve` و`agent`: السيرفر والبوّاب كل واحد لوحده |
| [`cmd/pacp/up.go`](../../../cmd/pacp/up.go) | ‏`up`: كله مع بعض، ويفتح المتصفح |
| [`cmd/pacp/admin.go`](../../../cmd/pacp/admin.go) | ‏`init` و`add-admin`: بداية فاضية باسمك |
| [`cmd/pacp/backend_linux.go`](../../../cmd/pacp/backend_linux.go) | أنهي باب: تمثيلي ولا WireGuard (على Linux) |
| [`cmd/pacp/backend_other.go`](../../../cmd/pacp/backend_other.go) | نفس الكلام على ويندوز وmacOS: التمثيلي بس |
| [`cmd/pacp/gateway.go`](../../../cmd/pacp/gateway.go) | ‏`add-gateway` و`replace-key` |
| [`cmd/pacp/guard_linux.go`](../../../cmd/pacp/guard_linux.go) | ‏`guard`: بيمنع أول ما الجهاز يفتح، قبل ما برنامج البوّاب يشتغل |
| [`cmd/pacp/guard_other.go`](../../../cmd/pacp/guard_other.go) | نفس الاسم في غير Linux: "محتاج Linux" |
| [`cmd/pacp/backup.go`](../../../cmd/pacp/backup.go) | ‏`backup` و`restore` و`new-token` |
| [`cmd/pacp/audit.go`](../../../cmd/pacp/audit.go) | ‏`audit-verify` و`audit-export` |
| [`tests/lab/main.go`](../../../tests/lab/main.go) | بيشغّل الشبكة دي للـ scripts |

**قلب المرحلة:**

```go
	switch kind {
	case "simulated":
		return enforce.NewSimulated(), nil
	case "wireguard":
		return enforce.NewWireGuard(enforce.WireGuardConfig{Interface: iface, StateFile: stateFile, Services: services})
	}
```

ده كل الاختيار بين المحاكاة والمنع الحقيقي. كل اللي فوقه مايعرفش معاه أنهي واحد، زي `Door` في النسخة الصغيرة بالظبط.

**اتأكد:**

```text
go run ./cmd/pacp demo
```

المفروض تشوف في الآخر `Acceptance checks: 31 passed, 0 failed`.

المرحلة ٨ والاختبارات بتاعتها محتاجة Linux و`sudo`. على ويندوز الاختبارات دي مابتتبنيش أصلًا، والباقي كله بيشتغل، ومابتكتبش `sudo`.

الأمر `go test` بيطبع `ok` جنب كل جزء. `no test files` مش مشكلة. وفي المرحلة ٤ بنبني بس، لأن اختبارات الـ controller محتاجة المرحلتين اللي بعدها.

**الفحص الأخير**، بعد المرحلة ٩ وبعد ما تنسخ فولدر `scripts`، لكل حاجة مع بعض. التاني بيمنع اتصالات حقيقية وآخره `Live WireGuard checks: 63 passed, 0 failed`:

```text
go test ./...
sudo ./scripts/live-wg-demo.sh
```

## اللي حوالين البرنامج

| المكان | فيه إيه |
|---|---|
| `scripts/` | العروض الحية (`live-demo.sh` و`live-wg-demo.sh` و`live-oidc.sh`)، وبناء النسخ (`release.sh`) |
| `tests/hard/` | الاختبارات الصعبة: هجمات وأعطال وحمل ومتصفح حقيقي. الشرح في [الفصل ٩](09-testing.md) |
| `packaging/` | التشغيل على ويندوز وDocker وsystemd |
| `Dockerfile` و`docker-compose.yml` | صورة Docker وتشغيلها |
| `.github/workflows/ci.yml` | نفس الاختبارات على GitHub |
| `examples/mini` | النسخة الصغيرة |

## إزاي تفهم أي function لوحدك

1. اقرا الكلام اللي فوقها.
2. دوّر مين بيناديها: `git grep -n "RevokeGrant("`.
3. افتح الاختبار بتاعها، وهتلاقي مثال جاهز: `git grep -n "RevokeGrant(" -- "*_test.go"`.
4. بوّظ سطر فيها وشغّل الاختبارات. الاختبار اللي يفشل بيقولك السطر ده كان لازمته إيه.

الرجوع لـ: [فهرس الفصول](../README.md)
