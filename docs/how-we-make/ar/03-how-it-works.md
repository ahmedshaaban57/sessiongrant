# ٣. بيشتغل إزاي من جوه

الفصل ده بيمشي معاك من أول ضغطة على الزرار لحد ما الـ packet يتمنع. لو كلمة مش واضحة، ارجع لـ [فصل المفاهيم](02-concepts.md).

## الصورة الكبيرة

```mermaid
flowchart LR
  Admin["Admin (browser)"] -->|HTTPS| C
  Eng["Engineer (browser)"] -->|HTTPS| C
  IdP["Dex / any OIDC provider"] <-->|sign-in| C
  C["Controller"] --- DB[("SQLite file")]
  A["Agent on the gateway"] -->|"sync every 2 s: reports up, signed snapshot down"| C
  A -->|peers| WG["WireGuard"]
  A -->|"rules with timeout"| NFT["nftables (kernel)"]
  L["Engineer's laptop"] ==>|encrypted tunnel| WG --> NFT -->|only if allowed| S["Internal service"]
```

كله **برنامج واحد** اسمه `pacp`، بيشتغل بأدوار مختلفة حسب الأمر:

| الأمر | الدور |
|---|---|
| `pacp up` | بيشغّل الـ controller والـ agent مع بعض ويفتح المتصفح. ده اللي بيستخدمه ملف `START_PACP.bat` |
| `pacp serve` | الـ controller لوحده |
| `pacp agent` | الـ agent لوحده |
| `pacp guard` | بيقفل الخدمات المحمية أول ما جهاز البوّاب يفتح، قبل ما الـ agent يشتغل |
| `pacp init` و `pacp add-admin` | بداية فاضية باسمك، وإضافة أدمن تاني |
| `pacp add-gateway` | بيسجّل بوّاب جديد ويطلّعله ملف خاص بيه |
| `pacp backup` و `pacp restore` | نسخة احتياطية (وممكن متشفّرة)، والرجوع ليها |
| `pacp audit-verify` و `pacp audit-export` | يتأكد إن محدش غيّر السجل، ويحفظه كملف CSV |
| `pacp replace-key` | مفتاح توقيع جديد لو القديم اتسرّب |
| `pacp seed` | بيعمل قاعدة بيانات فيها ناس وأجهزة وخدمات للتجربة |
| `pacp demo` | بيشغّل سيناريوهات القبول بساعات وهمية |
| `pacp status` و `pacp audit` | بيقروا قاعدة البيانات ويطبعوا الحالة والسجل |
| `pacp wglab` | معمل WireGuard للاختبارات على Linux |

ليه برنامج واحد؟ عشان التركيب يبقى نسخ ملف واحد، وعشان الـ controller والـ agent يفضلوا بنفس النسخة.

## أجزاء الكود

| الفولدر | شغلته |
|---|---|
| `cmd/pacp` | الأوامر اللي فوق |
| `internal/controller` | المكتب: مين مسموحله، التوقيع، حساب الحالة |
| `internal/store` | قاعدة البيانات: الجداول والـ triggers |
| `internal/policy` | شكل الـ grant والـ snapshot والتقارير، والتوقيع والتحقق |
| `internal/agent` | البوّاب: التحقق، العدّ التنازلي، strict mode |
| `internal/enforce` | تنفيذ القرار: نسخة simulated ونسخة WireGuard |
| `internal/httpapi` | الـ API وصفحة الويب (اسمها console) |
| `internal/oidcauth` | تسجيل الدخول بـ OIDC |
| `internal/tlsutil` | شهادة الـ HTTPS والـ pinning |
| `internal/clock` | الساعات: حقيقية ووهمية |
| `internal/demo` و `internal/sim` | سيناريوهات القبول والشبكة الوهمية بينهم |
| `internal/wglab` | معمل WireGuard |
| `tests/hard` | الاختبارات الصعبة |

لاحظ إن الـ agent مابيعرفش هو شغال على simulated ولا WireGuard. هو بيكلم **interface** اسمها `Backend` فيها أوامر زي Apply وRemove. كده ضفنا WireGuard الحقيقي بعدين من غير ما نغيّر فكرة الـ agent.

## رحلة grant من الأول للآخر

المثال: Dana (أدمن) بتدّي Sam ساعتين على `plant-historian` من `sam-maint-laptop`، الساعة 8:00.

### ١. الضغطة

المتصفح بيبعت للـ controller: مين، أنهي جهاز، أنهي خدمة، المدة، والسبب.

### ٢. الـ controller بيراجع

بيرفض لو أي حاجة من دول غلط:

- اللي بيطلب مش أدمن.
- الأدمن بيدّي نفسه (وبيتسجل إنه حاول).
- الجهاز مش بتاع Sam، أو متقاعد (retired).
- مفيش agent واقف قدام الخدمة دي.
- المدة صفر أو أكتر من 8 ساعات.
- مفيش سبب مكتوب، أو السبب أطول من 1024 حرف (bytes).

### ٣. بيمضي ويسجّل

بيكتب ورقة فيها: رقم الـ grant، مفتاح الجهاز، عنوانه جوه الـ tunnel، عنوان الخدمة والـ port، `issued_at = 8:00`، `expires_at = 10:00`، وحد الـ strict mode لو موجود. بيمضيها بـ Ed25519، ويكتبها في قاعدة البيانات مع سطر في السجل، في transaction واحدة.

الحالة دلوقتي: **PENDING ENFORCEMENT ACK**. يعني "كتبت، ومستني البوّاب".

### ٤. الـ agent بيسأل

كل ثانيتين الـ agent بيبعت: التقارير اللي عنده + nonce عشوائي جديد. والـ controller بيرد بـ **snapshot** ممضي فيه:

- وقت الـ controller دلوقتي.
- كل الـ grants الشغالة.
- الإلغاءات اللي لسه ماتأكدتش.
- الـ grants اللي خلصت ومحدش أكّد نهايتها.
- نفس الـ nonce.

### ٥. الـ agent بيتحقق

بالترتيب:

1. الـ nonce هو اللي أنا بعته؟ لو لأ، ده رد قديم أو لحد تاني: ارفض.
2. ختم الـ snapshot سليم؟
3. ختم كل grant سليم؟
4. الـ grant ده مكتوب بتاريخ في المستقبل؟ ارفض.
5. ساعة الحيطة بتاعتي بتقول إنه خلص؟ ماتفتحش.

### ٦. حساب الـ deadline

دي أهم معادلة في المشروع:

```text
remaining = expires_at - controller_time          (never more than expires_at - issued_at)
deadline  = my stopwatch when I SENT the request + remaining
```

مثال بالأرقام: الـ stopwatch عند الـ agent كان 500 ثانية لحظة إرسال السؤال. الـ controller رد وقال الساعة 8:00 والـ grant بيخلص 10:00. الباقي 7200 ثانية. يبقى الـ deadline عند 7700 على الـ stopwatch.

**ليه من وقت الإرسال مش وقت الاستلام؟** لو الرد اتأخر 5 ثواني في السكة، والعدّ بدأ من وقت الاستلام، Sam هياخد 5 ثواني زيادة. لما نعد من وقت الإرسال، التأخير ممكن **يقصّر** المدة بس، ومايطوّلهاش أبداً. الغلطة دي كانت في الكود فعلاً واتصلحت أول ليلة.

**ليه بنطرح الوقتين من ساعة الـ controller؟** عشان لو ساعة الـ controller كلها غلط بساعة، الفرق بين الاتنين يفضل صح.

### ٧. فتح الباب

**على ويندوز/ماك (simulated):** الـ agent بيكتب القاعدة في جدول في الذاكرة. خلاص.

**على Linux (حقيقي):**

1. بيضيف جهاز Sam كـ peer في WireGuard، ومسموحله بعنوان واحد بس، مثلاً `100.64.0.2`.
2. بيضيف عنصر في الـ set بتاع nftables: `100.64.0.2 . 10.20.0.15 . 443` ومعاه timeout = المدة الباقية.

القواعد الأساسية في الـ firewall تلاتة:

```text
NOT from the tunnel AND going to a protected service            ->  drop
from the tunnel AND (source, destination, port) is in the set  ->  accept
from the tunnel                                                 ->  drop
```

أول قاعدة بتقفل باب خلفي: جهاز ورا البوّاب بيحاول يوصل لخدمة تانية من غير ما يدخل من الـ tunnel. البوّاب بيعرف قايمة الخدمات المحمية من الـ snapshot الممضي. القاعدة دي اتضافت بعد تجربة الاختراق ([فصل ٤](04-the-story.md)، الخطوة ٣٨)، وبقت تغطي كمان خدمة شغالة على جهاز البوّاب نفسه (الخطوة ٤٣).

ومع كل دورة الـ agent بيبص على القواعد في الـ kernel. لو برنامج تاني مسحها أو غيّرها، بيرجّعها ويبلّغ الأدمن.

وقرار مهم: مفيش القاعدة المشهورة "اسمح للاتصالات المفتوحة تكمّل" (`ct state established accept`). يعني **كل packet** بيتراجع، حتى لو الاتصال مفتوح من ساعة. النتيجة: لما الصلاحية تتلغي، الاتصال المفتوح بيتقطع في وقتها.

### ٨. التأكيد

الـ agent بيبعت تقرير `installed` في نفس الدورة. الحالة تبقى **ACTIVE (agent confirmed)**.

### ٩. النهاية، بطريقة من اتنين

**أ. الوقت خلص.** فيه عدّاد جوه الـ agent بيبص كل 200 مللي ثانية. وصل للـ deadline؟ يشيل القاعدة ويكتب `expired_locally`. لو الـ controller واقع، التقرير يستنى في طابور لحد ما يرجع. ولو الـ agent نفسه مقتول، الـ kernel timeout بيشيل العنصر.

**ب. أدمن داس Revoke.** نكمّل تحت.

## رحلة إلغاء والشبكة مقطوعة

```mermaid
sequenceDiagram
  participant Dana as Dana (admin)
  participant C as Controller
  participant A as Agent
  Note over C,A: network is cut
  Dana->>C: Revoke
  C->>C: write the revocation + audit row
  C-->>Dana: REVOCATION PENDING (worst case: stops by 10:02)
  A--xC: sync fails, keeps enforcing locally
  Note over C,A: network is back
  A->>C: sync (nonce)
  C-->>A: signed snapshot, revoked: [grant]
  A->>A: remove rule and WireGuard peer
  A->>C: report "removed"
  C-->>Dana: REVOKED (agent confirmed removal)
```

**أسوأ وقت** بيتحسب كده: ميعاد انتهاء الـ grant + دقيقتين مهلة. ولو الخدمة strict بحد 10 دقايق مثلاً، يبقى آخر مرة شفنا فيها الـ agent + 10 دقايق + دقيقتين مهلة، لو ده أقرب.

## كل الحالات ومعناها

| الحالة | معناها ببساطة |
|---|---|
| `PENDING ENFORCEMENT ACK` | اتكتب، والبوّاب لسه ماردش |
| `ACTIVE (agent confirmed)` | مفتوح والبوّاب أكّد |
| `REJECTED BY AGENT` | البوّاب رفض ينفذه، والسبب مكتوب |
| `REVOCATION PENDING` | اتلغى على الورق، وممكن يكون لسه مفتوح |
| `REVOKED (agent confirmed removal)` | اتلغى والبوّاب أكّد إنه شاله |
| `REVOKED (agent confirmed after restart: not in data plane)` | البوّاب كان واقع، رجع وبص بنفسه ولقاه مقفول |
| `REVOKED (never sent to an agent; agent confirmed not in data plane)` | اتلغى قبل ما يوصل للبوّاب أصلاً، وبرضه بص واتأكد |
| `REVOKED; agent confirmed grant expired locally` | البوّاب ماوصلوش الإلغاء، بس الوقت خلص عنده وقفل |
| `REVOKED; past local expiry deadline (inferred, agent unconfirmed)` | **استنتاج**: المفروض خلص، بس محدش أكّد |
| `REVOKED; agent out of contact past strict-mode bound (inferred, agent unconfirmed)` | **استنتاج**: المفروض strict mode قفله |
| `EXPIRED (agent confirmed)` | خلص في ميعاده والبوّاب أكّد |
| `EXPIRED (agent confirmed after restart: not in data plane)` | خلص والبوّاب واقع، ولما رجع اتأكد |
| `EXPIRED (controller clock; agent not yet confirmed)` | ميعاده عدّى على ساعة المكتب ومستنيين التأكيد |

خد بالك من كلمة **inferred**: البرنامج بيفرّق بين "أنا متأكد" و"أنا مستنتج"، وبيكتبها.

## قاعدة البيانات

ملف SQLite واحد. الجداول المهمة:

| الجدول | فيه إيه | مين بيكتب فيه |
|---|---|---|
| `users`, `devices`, `services`, `agents` | الناس والأجهزة والخدمات والبوّابين | الـ controller |
| `grants` | التصاريح الممضية | الـ controller |
| `revocations` | الإلغاءات (سطر جديد، مش تعديل في الـ grant) | الـ controller |
| `deliveries` | إيه اللي **اتبعت** للـ agent | الـ controller |
| `enforcement_reports` | إيه اللي الـ agent **أكّده** | من تقارير الـ agent بس |
| `access_requests` | الطلبات | الـ controller |
| `audit_events` | السجل، وكل سطر مكتوب عليه مصدره `controller` أو `agent` | الاتنين |
| `audit_chain` | بصمة وتوقيع لكل سطر في السجل، وكل بصمة جواها بصمة اللي قبلها | الـ controller |
| `user_identities`, `sessions`, `oidc_login_states` | تسجيل الدخول | الـ controller |

لاحظ الفصل بين `revocations` و`enforcement_reports`: ده هو "اتسجّل غير اتأكد" وهو مكتوب جوه تصميم الجداول نفسه.

## السجل اللي بيكشف التعديل

كل سطر جديد في السجل بيتحسبله **بصمة** (SHA-256) من حاجتين: السطر نفسه + بصمة السطر اللي قبله. وبعدين البصمة بتتمضي بمفتاح التوقيع. فالسطور مربوطة في بعض زي السلسلة.

- غيّرت سطر قديم؟ بصمته تتغير، والسلسلة تتكسر من عنده.
- مسحت سطر من النص؟ اللي بعده مايركبش.
- `pacp audit-verify` بيمشي على السلسلة كلها ويقولك أول سطر فيه مشكلة.

**حدودها:** حد مسح **آخر** سطور بس، السلسلة اللي فاضلة سليمة. عشان كده الأمر بيطبعلك سطر اسمه **Head** (آخر رقم وآخر بصمة) تحفظه في مكان تاني وتقارن بيه. واللي معاه مفتاح التوقيع نفسه يقدر يعمل سلسلة جديدة من الأول.

## تسجيل الدخول

فيه طريقتين:

1. **Token**: للتجربة وللـ scripts. لما تشغّل `pacp up`، المتصفح بيفتح وانت داخل، لأن التوكن بيتحط في آخر اللينك بعد علامة `#`. الجزء ده من اللينك المتصفح مابيبعتوش للسيرفر.
2. **OIDC**: للشركات. بتدخل بحسابك عند الـ IdP، والدور بيتحدد من الـ groups في كل مرة تدخل. وأي أكشن أدمن محتاج دخول عمره أقل من 15 دقيقة.

الفرق مهم: `pacp up` بيستخدم الطريقة الأولى. الـ OIDC محتاج تشغيل `pacp serve` بإعدادات زيادة.

## التالي

[فصل ٤: الحكاية خطوة خطوة](04-the-story.md)
