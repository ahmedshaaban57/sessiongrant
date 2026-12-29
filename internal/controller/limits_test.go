package controller

import (
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// What a gateway sends is only changed when it is impossible or too long.
func TestTidyKeepsWhatIsPossible(t *testing.T) {
	c := &Controller{clk: clock.Real{}}
	for year, kept := range map[int]bool{0: false, 1: true, 9999: true, 10000: false} {
		in := time.Date(year, 6, 1, 0, 0, 0, 0, time.UTC)
		out := c.tidy(policy.Report{AgentTime: in, Detail: "d"})
		if got := out.AgentTime.Equal(in); got != kept || strings.Contains(out.Detail, "impossible time") == kept {
			t.Errorf("year %d: kept = %v, detail %q", year, got, out.Detail)
		}
	}
	if s := strings.Repeat("x", 10); clip(s, 10) != s || clip(s, 9) != s[:9]+"…" {
		t.Errorf("clip: %q, %q", clip(s, 10), clip(s, 9))
	}
}

func TestSamePerson(t *testing.T) {
	mona := store.User{ID: "1", Email: "Mona@example.com"}
	for _, c := range []struct {
		b    store.User
		want bool
	}{{mona, true}, {store.User{ID: "2", Email: "mona@EXAMPLE.com"}, true}, {store.User{ID: "1", Email: "new@example.com"}, true}, {store.User{ID: "2", Email: "sam@example.com"}, false}} {
		if got := samePerson(mona, c.b); got != c.want {
			t.Errorf("samePerson(%v) = %v", c.b, got)
		}
	}
}
