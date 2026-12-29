package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

var at = time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

func event(i int) store.AuditEvent {
	return store.AuditEvent{RecordedAt: at.Add(time.Duration(i) * time.Second), Source: "controller", Actor: "dana@example.com", Kind: "test", Message: fmt.Sprintf("event %d", i)}
}

func signer(t *testing.T) (ed25519.PublicKey, func([]byte) []byte) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, func(m []byte) []byte { return ed25519.Sign(priv, m) }
}

// chained returns a database with 3 events from before the chain and 5 after.
func chained(t *testing.T) (path string, key ed25519.PublicKey, head store.AuditHead) {
	t.Helper()
	ctx := context.Background()
	path = filepath.Join(t.TempDir(), "a.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	add := func(from, to int) {
		for i := from; i < to; i++ {
			if err := st.AppendAudit(ctx, event(i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(0, 3)
	key, sign := signer(t)
	if n, err := st.SetAuditSigner(ctx, sign); err != nil || n != 3 {
		t.Fatalf("adopted %d, %v", n, err)
	}
	add(3, 8)
	if n, err := st.SetAuditSigner(ctx, sign); err != nil || n != 0 {
		t.Fatalf("a second start must adopt nothing: %d, %v", n, err)
	}
	head, n, err := st.VerifyAudit(ctx, key, nil)
	if err != nil || n != 8 || head.ID != 8 {
		t.Fatalf("untouched log: %v events, head %v, %v", n, head, err)
	}
	return path, key, head
}

func TestAuditChainShowsEveryEdit(t *testing.T) {
	// Each case is what somebody with the database file, but not the signing
	// key, could do. The triggers are in their way only until they drop them.
	const free = `DROP TRIGGER audit_events_append_only_update; DROP TRIGGER audit_events_append_only_delete;
		DROP TRIGGER audit_chain_append_only_update; DROP TRIGGER audit_chain_append_only_delete;`
	for name, c := range map[string]struct{ sql, want string }{
		"edit a message":           {`UPDATE audit_events SET message='nothing happened' WHERE id=5`, "event 5 does not match"},
		"edit who did it":          {`UPDATE audit_events SET actor='lee@example.com' WHERE id=2`, "event 2 does not match"},
		"edit a time":              {`UPDATE audit_events SET recorded_at='2026-12-28T08:00:00Z' WHERE id=6`, "event 6 does not match"},
		"move text between fields": {`UPDATE audit_events SET actor='', kind=actor||kind WHERE id=6`, "event 6 does not match"},
		"remove one":               {`DELETE FROM audit_events WHERE id=4`, "event 5 does not match"},
		"remove one and its link":  {`DELETE FROM audit_chain WHERE event_id=4; DELETE FROM audit_events WHERE id=4`, "event 5 does not match"},
		"remove the newest event":  {`DELETE FROM audit_events WHERE id=8`, "event 8 was removed"},
		"add one":                  {`INSERT INTO audit_events(recorded_at,source,actor,kind,message) VALUES('2026-12-28T10:00:00Z','controller','x','y','z')`, "event 9 was not written by the controller"},
		"add one with a copied signature": {`INSERT INTO audit_events(recorded_at,source,actor,kind,message) VALUES('2026-12-28T10:00:00Z','controller','x','y','z');
			INSERT INTO audit_chain SELECT 9,hash,signature FROM audit_chain WHERE event_id=8`, "event 9 does not match"},
		"swap signatures":          {`UPDATE audit_chain SET signature=(SELECT signature FROM audit_chain WHERE event_id=7) WHERE event_id=3`, "event 3 is not signed"},
		"swap the first signature": {`UPDATE audit_chain SET signature=(SELECT signature FROM audit_chain WHERE event_id=7) WHERE event_id=1`, "event 1 is not signed"},
	} {
		t.Run(name, func(t *testing.T) {
			path, key, _ := chained(t)
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(strings.Split(c.sql, ";")[0]); err == nil && !strings.HasPrefix(name, "add") {
				t.Fatal("the append-only triggers must refuse this")
			}
			if strings.HasPrefix(name, "add") { // undo the plain insert that is allowed
				raw.Exec(free + `DELETE FROM audit_events WHERE id=9; UPDATE sqlite_sequence SET seq=8`)
			} else if _, err := raw.Exec(free); err != nil {
				t.Fatal(err)
			}
			if _, err := raw.Exec(c.sql); err != nil {
				t.Fatal(err)
			}
			raw.Close()
			st, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			_, _, err = st.VerifyAudit(context.Background(), key, nil)
			if !errors.Is(err, store.ErrAuditBroken) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

func TestAuditChainWrongKeyAndCutOff(t *testing.T) {
	ctx := context.Background()
	path, key, head := chained(t)
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	other, sign := signer(t)
	if _, _, err := st.VerifyAudit(ctx, other, nil); !errors.Is(err, store.ErrAuditBroken) {
		t.Fatalf("another key must not verify: %v", err)
	}
	parsed, err := store.ParseAuditHead(head.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.VerifyAudit(ctx, key, &parsed); err != nil {
		t.Fatalf("the saved head is still there: %v", err)
	}

	// A key change: the new key signs from here on and names the old one.
	if _, err := st.SetAuditSigner(ctx, sign); err != nil {
		t.Fatal(err)
	}
	e := event(9)
	e.Kind, e.Message = store.KindKeyReplaced, "changed. "+store.OldKeyMark+base64.StdEncoding.EncodeToString(key)
	if err := st.AppendAudit(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAudit(ctx, event(10)); err != nil {
		t.Fatal(err)
	}
	if _, n, err := st.VerifyAudit(ctx, other, &parsed); err != nil || n != 10 {
		t.Fatalf("after a key change: %d, %v", n, err)
	}
	if _, _, err := st.VerifyAudit(ctx, key, nil); !errors.Is(err, store.ErrAuditBroken) {
		t.Fatalf("the old key alone must not vouch for new events: %v", err)
	}

	raw, _ := sql.Open("sqlite", path)
	if _, err := raw.Exec(`DROP TRIGGER audit_events_append_only_delete; DROP TRIGGER audit_chain_append_only_delete;
		DELETE FROM audit_chain WHERE event_id>6; DELETE FROM audit_events WHERE id>6`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	if _, _, err := st.VerifyAudit(ctx, key, nil); err != nil {
		t.Fatalf("a shorter chain is valid by itself: %v", err)
	}
	if _, _, err := st.VerifyAudit(ctx, key, &parsed); !errors.Is(err, store.ErrAuditBroken) || !strings.Contains(err.Error(), "cut off") {
		t.Fatalf("the saved head must show that the end is missing: %v", err)
	}
	for _, bad := range []string{"", "8", "8:zz", "x:" + strings.Repeat("0", 64), "8:00"} {
		if _, err := store.ParseAuditHead(bad); err == nil {
			t.Errorf("%q accepted as a head", bad)
		}
	}
}

// Two programs on one database (the server and a command) must not fork the
// chain or fail.
func TestAuditChainWithTwoWriters(t *testing.T) {
	ctx := context.Background()
	path, _, _ := chained(t)
	key, sign := signer(t)
	raw, _ := sql.Open("sqlite", path)
	raw.Exec(`DROP TRIGGER audit_chain_append_only_delete; DELETE FROM audit_chain`)
	raw.Close()
	errc := make(chan error, 2)
	for range 2 {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if _, err := st.SetAuditSigner(ctx, sign); err != nil {
			t.Fatal(err)
		}
		go func() {
			for i := range 100 {
				if err := st.AppendAudit(ctx, event(i)); err != nil {
					errc <- err
					return
				}
			}
			errc <- nil
		}()
	}
	for range 2 {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	st, _ := store.Open(path)
	defer st.Close()
	if _, n, err := st.VerifyAudit(ctx, key, nil); err != nil || n != 208 {
		t.Fatalf("%d events, %v", n, err)
	}
}

func TestAuditFilterTextAndNewest(t *testing.T) {
	ctx := context.Background()
	path, _, _ := chained(t)
	st, _ := store.Open(path)
	defer st.Close()
	ids := func(f store.AuditFilter) string {
		evs, err := st.ListAudit(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, e := range evs {
			s = append(s, fmt.Sprint(e.ID))
		}
		return strings.Join(s, " ")
	}
	for _, c := range []struct {
		f    store.AuditFilter
		want string
	}{
		{store.AuditFilter{Newest: 3}, "6 7 8"}, {store.AuditFilter{Text: "EVENT 4"}, "5"}, {store.AuditFilter{Text: "%"}, ""},
		{store.AuditFilter{Text: "dana", Newest: 1}, "8"}, {store.AuditFilter{Source: "agent"}, ""}, {store.AuditFilter{Newest: 100}, "1 2 3 4 5 6 7 8"},
		{store.AuditFilter{Text: "' OR 1=1 --"}, ""},
	} {
		if got := ids(c.f); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.f, got, c.want)
		}
	}
}

// An event that announces a key change must name a real key.
func TestAuditChainOldKeyMustBeAKey(t *testing.T) {
	ctx := context.Background()
	for _, old := range []string{"", "!!", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33))} {
		path, _, _ := chained(t)
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		key, sign := signer(t)
		if _, err := st.SetAuditSigner(ctx, sign); err != nil {
			t.Fatal(err)
		}
		e := event(9)
		e.Kind, e.Message = store.KindKeyReplaced, "changed. "+store.OldKeyMark+old
		if err := st.AppendAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.VerifyAudit(ctx, key, nil); !errors.Is(err, store.ErrAuditBroken) {
			t.Errorf("%q: %v", old, err)
		}
		st.Close()
	}
}

// The format is public (docs/SIGNING_KEY.md): other programs check it, so a
// hash must stay what it was.
func TestAuditHashIsFixed(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, sign := signer(t)
	if _, err := st.SetAuditSigner(ctx, sign); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAudit(ctx, store.AuditEvent{RecordedAt: at, Source: "controller", Actor: "a@example.com", Kind: "test", Message: "<b> & \"صيانة\""}); err != nil {
		t.Fatal(err)
	}
	head, _, err := st.VerifyAudit(ctx, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	when, _ := json.Marshal(at)
	line := "[1," + string(when) + `,"controller","a@example.com","test",null,null,null,null,0,"<b> & \"صيانة\""]` + "\n"
	want := sha256.Sum256([]byte("pacp audit event v1\n" + line))
	if head.String() != fmt.Sprintf("1:%x", want) {
		t.Fatalf("head %s, want the hash of %s", head, line)
	}
}
