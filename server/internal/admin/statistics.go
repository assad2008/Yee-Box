package admin

import (
	"database/sql"
	"encoding/json"
	"time"

	"yeebox/server/internal/policy"
	"yeebox/server/internal/session"
	"yeebox/server/internal/storage"
	"yeebox/server/internal/telemetry"
)

type bytePair struct{ up, down int64 }
type usageKey struct{ identity, group, entry string }
type accounting struct {
	cursor    uint64
	live      map[string]bytePair
	lastPrune time.Time
	gap       bool
}

func (s *Server) recordTraffic(obs *telemetry.Observation) error {
	var live []session.SessionInfo
	var closed []session.HistoryEntry
	var next uint64
	var gap bool
	if s.app != nil {
		live, closed, next, gap = s.app.AccountingSnapshot(s.accounting.cursor)
	}
	return s.saveAccounting(obs, live, closed, next, gap)
}

func (s *Server) saveAccounting(obs *telemetry.Observation, live []session.SessionInfo, closed []session.HistoryEntry, next uint64, gap bool) error {
	now := obs.At
	p := s.store.Current()
	obs.Incremental = true
	obs.DataGap = gap || s.accounting.gap
	entries := map[string]string{}
	for _, e := range p.Entries {
		entries[e.DeviceID+"\x00"+e.RuleID] = e.ID
	}
	devices := map[string]*policy.Device{}
	for i := range p.Devices {
		devices[p.Devices[i].ID] = &p.Devices[i]
	}
	usage := map[usageKey]bytePair{}
	nextLive := map[string]bytePair{}
	add := func(ref, device, rule string, up, down int64) {
		prev := s.accounting.live[ref]
		up -= prev.up
		down -= prev.down
		if up < 0 || down < 0 {
			obs.DataGap = true
			return
		}
		if up == 0 && down == 0 {
			return
		}
		obs.BytesUpTotal += up
		obs.BytesDownTotal += down
		d := devices[device]
		if d == nil {
			return
		}
		k := usageKey{d.InternalID, d.GroupID, entries[device+"\x00"+rule]}
		v := usage[k]
		v.up += up
		v.down += down
		usage[k] = v
	}
	for _, x := range live {
		nextLive[x.Ref] = bytePair{x.BytesUp, x.BytesDown}
		add(x.Ref, x.DeviceID, x.RuleID, x.BytesUp, x.BytesDown)
	}
	for _, h := range closed {
		add(h.Ref, h.DeviceID, h.RuleID, h.BytesUp, h.BytesDown)
		obs.Results = append(obs.Results, telemetry.ResultEvent{Ref: h.Ref, ClosedAt: h.ClosedAt, AcceptedAt: h.AcceptedAt, ReadyAt: h.ReadyAt, State: h.StateAtClose, Code: h.Code, DeviceID: h.DeviceID, RuleID: h.RuleID})
	}
	prune := now.Sub(s.accounting.lastPrune) >= time.Hour
	err := storage.Write(s.db, func(tx *sql.Tx) error {
		for _, h := range closed {
			d := devices[h.DeviceID]
			if d == nil {
				continue
			}
			h.ControlID = ""
			raw, err := json.Marshal(h)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT OR IGNORE INTO connections(ref,closed,identity,grp,body) VALUES(?,?,?,?,?)", h.Ref, h.ClosedAt.UnixNano(), d.InternalID, d.GroupID, raw); err != nil {
				return err
			}
		}
		for k, v := range usage {
			if _, err := tx.Exec("INSERT INTO usage VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET up=up+excluded.up,down=down+excluded.down", now.UnixNano(), k.identity, k.group, k.entry, v.up, v.down); err != nil {
				return err
			}
		}
		if prune {
			r := p.Node.Retention
			for q, arg := range map[string]int64{
				"DELETE FROM connections WHERE closed<?":      now.AddDate(0, 0, -r.ConnectionsDays).UnixNano(),
				"DELETE FROM samples WHERE at<?":              now.Add(-2 * time.Hour).UnixNano(),
				"DELETE FROM usage WHERE at<?":                now.AddDate(0, 0, -r.TrafficDayDays).UnixNano(),
				"DELETE FROM buckets WHERE tier='m' AND at<?": now.AddDate(0, 0, -r.TrafficMinuteDays).Unix(),
				"DELETE FROM buckets WHERE tier='h' AND at<?": now.AddDate(0, 0, -r.TrafficHourDays).Unix(),
				"DELETE FROM buckets WHERE tier='d' AND at<?": now.AddDate(0, 0, -r.TrafficDayDays).Unix(),
				"DELETE FROM replay WHERE expires<?":          now.Unix(),
			} {
				if _, err := tx.Exec(q, arg); err != nil {
					return err
				}
			}
		}
		s.telemetry.Observe(*obs)
		return s.telemetry.Save(tx)
	})
	if err != nil {
		s.accounting.gap = true
		return err
	}
	s.accounting.gap = false
	s.accounting.live = nextLive
	s.accounting.cursor = next
	if prune {
		s.accounting.lastPrune = now
	}
	return nil
}

// Keep history scoped to both the recorded group and the current identity.
func (s *Server) history(acc Account, p *policy.Policy, from, to time.Time, ref string) []session.HistoryEntry {
	out := []session.HistoryEntry{}
	query := "SELECT identity,grp,body FROM connections WHERE 1=1"
	args := []any{}
	if !from.IsZero() {
		query += " AND closed>=?"
		args = append(args, from.UnixNano())
	}
	if !to.IsZero() {
		query += " AND closed<=?"
		args = append(args, to.UnixNano())
	}
	if ref != "" {
		query += " AND ref IN (?,?,?)"
		args = append(args, ref, "s_"+ref, "q_"+ref)
	}
	rows, err := s.db.Query(query+" ORDER BY closed DESC LIMIT 10000", args...)
	if err != nil {
		s.log.Error("history query", "error", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, grp string
		var raw []byte
		var h session.HistoryEntry
		if rows.Scan(&id, &grp, &raw) != nil || !inGroupScope(acc, grp) || json.Unmarshal(raw, &h) != nil {
			continue
		}
		if d := p.DeviceByID(h.DeviceID); d != nil && d.InternalID == id && inGroupScope(acc, d.GroupID) {
			out = append(out, h)
		}
	}
	return out
}

func (s *Server) usageRows(acc Account, p *policy.Policy, from, to time.Time, device, group, entry string) (map[usageKey]bytePair, error) {
	rows, err := s.db.Query("SELECT identity,grp,entry,sum(up),sum(down) FROM usage WHERE at>=? AND at<=? GROUP BY identity,grp,entry", from.UnixNano(), to.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := map[string]string{}
	for _, d := range p.Devices {
		if inGroupScope(acc, d.GroupID) {
			ids[d.InternalID] = d.ID
		}
	}
	out := map[usageKey]bytePair{}
	for rows.Next() {
		var k usageKey
		var v bytePair
		if err = rows.Scan(&k.identity, &k.group, &k.entry, &v.up, &v.down); err != nil {
			return nil, err
		}
		k.identity = ids[k.identity]
		if k.identity == "" || !inGroupScope(acc, k.group) || device != "" && device != k.identity || group != "" && group != k.group || entry != "" && entry != k.entry {
			continue
		}
		out[k] = v
	}
	return out, rows.Err()
}
