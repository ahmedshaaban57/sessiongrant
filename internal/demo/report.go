package demo

// Printing: the status of a grant, and the log.

import (
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// fmtT prints a time, or a dash if there is none.
func fmtT(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05Z")
}

// clean makes text that people or gateways sent safe for a terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if store.Unprintable(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// ackLine prints one confirmation of the agent, or that there is none.
func ackLine(r *store.EnforcementReport) string {
	if r == nil {
		return "not confirmed"
	}
	sim := ""
	if r.Simulated {
		sim = " [SIMULATED]"
	}
	return fmt.Sprintf("%s at agent time %s (received %s)%s", r.Kind, fmtT(&r.AgentTime), fmtT(&r.ReceivedAt), sim)
}

// PrintGrantStatus prints an administrator's status card for one grant.
func PrintGrantStatus(w io.Writer, s controller.GrantStatus) {
	g := s.Grant
	fmt.Fprintf(w, "  Grant %s  =>  %s\n", g.ID, s.Status)
	fmt.Fprintf(w, "    %s\n", clean(s.Explanation))
	fmt.Fprintf(w, "    who has access   : %s <%s>\n", clean(s.User.Name), s.User.Email)
	fmt.Fprintf(w, "    granted by       : %s <%s> at %s\n", s.GrantedBy.Name, s.GrantedBy.Email, fmtT(&g.IssuedAt))
	fmt.Fprintf(w, "    reason           : %s\n", clean(g.Reason))
	fmt.Fprintf(w, "    device           : %s (wg key %s…)\n", s.Device.Name, s.Device.WGPublicKey[:12])
	fmt.Fprintf(w, "    service          : %s (%s) via agent %s\n", s.Service.Name, s.Service.Address, s.Agent.Name)
	fmt.Fprintf(w, "    expires          : %s (controller clock)\n", fmtT(&g.ExpiresAt))
	if g.MaxOffline > 0 {
		fmt.Fprintf(w, "    offline mode     : strict, agent denies after %s without controller contact\n", g.MaxOffline)
	} else {
		fmt.Fprintf(w, "    offline mode     : best effort, agent enforces until local expiry\n")
	}
	if s.EnforcedBy != nil {
		fmt.Fprintf(w, "    worst-case stop  : %s (if the agent never acknowledges)\n", fmtT(s.EnforcedBy))
	}
	fmt.Fprintf(w, "    CONTROL PLANE RECORDED\n")
	fmt.Fprintf(w, "      state          : %s\n", s.Recorded)
	if g.Revocation != nil {
		fmt.Fprintf(w, "      revoked        : by %s at %s (%s)\n", s.RevokedBy.Name, fmtT(&g.Revocation.RevokedAt), clean(g.Revocation.Reason))
	}
	fmt.Fprintf(w, "      grant sent     : %s\n", fmtT(s.GrantSentAt))
	if g.Revocation != nil {
		fmt.Fprintf(w, "      revocation sent: %s\n", fmtT(s.RevocationSentAt))
	}
	fmt.Fprintf(w, "    ENFORCEMENT AGENT CONFIRMED\n")
	fmt.Fprintf(w, "      installed      : %s\n", ackLine(s.InstalledAck))
	if g.Revocation != nil {
		fmt.Fprintf(w, "      revocation ack : %s\n", ackLine(s.RemovedAck))
	}
	fmt.Fprintf(w, "      local expiry   : %s\n", ackLine(s.ExpiredAck))
	if s.Agent.LastSeenAt != nil {
		fmt.Fprintf(w, "      agent last seen: %s\n", fmtT(s.Agent.LastSeenAt))
	}
}

// PrintAudit prints audit events split by source.
func PrintAudit(ctx context.Context, w io.Writer, st *store.Store, f store.AuditFilter) error {
	evs, err := st.ListAudit(ctx, f)
	if err != nil {
		return err
	}
	var ctrl, ag []store.AuditEvent
	for _, e := range evs {
		if e.Source == "agent" {
			ag = append(ag, e)
		} else {
			ctrl = append(ctrl, e)
		}
	}
	fmt.Fprintf(w, "\n  AUDIT: CONTROL PLANE RECORDED (%d events; what the controller decided or sent)\n", len(ctrl))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "    #\tcontroller time\tactor\tevent\tgrant\tdetail")
	for _, e := range ctrl {
		fmt.Fprintf(tw, "    %d\t%s\t%s\t%s\t%s\t%s\n", e.ID, fmtT(&e.RecordedAt), clean(e.Actor), e.Kind, dash(e.GrantID), clean(e.Message))
	}
	tw.Flush()
	fmt.Fprintf(w, "\n  AUDIT: ENFORCEMENT AGENT CONFIRMED (%d events; reported by the agent, agent clock + receipt time)\n", len(ag))
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "    #\tagent seq\tagent time\treceived (ctrl)\tevent\tgrant\tdetail")
	for _, e := range ag {
		fmt.Fprintf(tw, "    %d\t%d\t%s\t%s\t%s\t%s\t%s\n", e.ID, *e.AgentSeq, fmtT(e.AgentTime), fmtT(&e.RecordedAt), e.Kind, dash(e.GrantID), clean(e.Message))
	}
	tw.Flush()
	return nil
}

// dash prints a dash in place of nothing.
func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// PrintStatusTable prints a one-line-per-grant summary.
func PrintStatusTable(w io.Writer, ss []controller.GrantStatus) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  grant\tuser\tdevice\tservice\texpires\trecorded\tagent confirmed\tstatus")
	for _, s := range ss {
		conf := []string{}
		for _, r := range []*store.EnforcementReport{s.InstalledAck, s.RemovedAck, s.ExpiredAck, s.RejectedAck} {
			if r != nil {
				conf = append(conf, r.Kind)
			}
		}
		c := "none"
		if len(conf) > 0 {
			c = strings.Join(conf, ",")
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.Grant.ID, s.User.Name, s.Device.Name, s.Service.Name,
			fmtT(&s.Grant.ExpiresAt), s.Recorded, c, s.Status)
	}
	tw.Flush()
}
