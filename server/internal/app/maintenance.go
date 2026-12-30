package app

import (
	"time"
	"yeebox/server/internal/policy"
)

type MaintenanceEvent struct {
	ID, Result string
	Count      int
}

// MaintenanceTick acts only on the captured connection refs, never on a later
// connection from the same device. The engine gates new admissions until the
// expiry decision is durable.
func (a *App) MaintenanceTick(store *policy.Store, now time.Time) []MaintenanceEvent {
	p := store.Current()
	if len(p.Maintenance) == 0 {
		return nil
	}
	live := a.LiveSessions()
	e := store.Engine()
	var events []MaintenanceEvent
	for _, w := range p.Maintenance {
		st, _ := policy.ParseTime(w.StartsAt)
		end, _ := policy.ParseTime(w.EndsAt)
		expired := !now.Before(end)
		if now.Before(st) || store.WindowResult(w) != "" || expired && !w.Drain {
			continue
		}
		result := "ended"
		count := 0
		for _, si := range live {
			if !si.AcceptedAt.Before(end) {
				continue
			}
			d := p.DeviceByID(si.DeviceID)
			en := e.EntryFor(si.DeviceID, si.RuleID)
			match := w.Scope == "node" || w.Scope == "group" && d != nil && d.GroupID == w.Target || w.Scope == "device" && w.Target == si.DeviceID || w.Scope == "entry" && en != nil && en.ID == w.Target
			if !match {
				continue
			}
			if si.State == "active" {
				if !expired {
					continue
				}
				count++
				if w.TimeoutPolicy != "force_close" {
					result = "held"
					continue
				}
				result = "force_closed"
			}
			if store.Version() != p.Version {
				return events
			}
			_, _ = a.DisconnectConnection(si.Ref, "CANCELED")
		}
		if expired {
			if err := store.CompleteWindow(w, p.Version, result); err != nil {
				a.log.Error("maintenance result", "error", err)
				continue
			}
			events = append(events, MaintenanceEvent{w.ID, result, count})
		}
	}
	return events
}
