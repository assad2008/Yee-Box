package telemetry

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Only public notification state is persisted, never channel URLs or secrets.
type notificationState struct {
	Alerts     map[string]*Alert
	Order      []string
	Deliveries []Delivery
	Active     map[string]string
}

func (c *Collector) Save(tx *sql.Tx) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	state := notificationState{c.alerts, c.order, c.deliv, map[string]string{}}
	for key, st := range c.conds {
		if st.activeID != "" && c.alerts[st.activeID] != nil {
			state.Active[key] = st.activeID
		}
	}
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO notification_state VALUES(1,?)", b); err != nil {
		return err
	}
	if len(c.samples) == 0 {
		return nil
	}
	s := c.samples[len(c.samples)-1]
	b, err = json.Marshal(s)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO samples VALUES(?,?)", s.At.UnixNano(), b); err != nil {
		return err
	}
	for tier, bucket := range map[string]*Bucket{"m": c.minutes[s.At.Truncate(time.Minute).Unix()], "h": c.hours[s.At.Truncate(time.Hour).Unix()], "d": c.days[s.At.UTC().Truncate(24*time.Hour).Unix()]} {
		if bucket == nil {
			continue
		}
		raw, e := json.Marshal(bucket)
		if e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT OR REPLACE INTO buckets VALUES(?,?,?)", tier, bucket.Start.Unix(), raw); e != nil {
			return e
		}
	}
	return nil
}

func (c *Collector) Restore(db *sql.DB) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b []byte
	err := db.QueryRow("SELECT body FROM notification_state WHERE id=1").Scan(&b)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil {
		var state notificationState
		if err = json.Unmarshal(b, &state); err != nil {
			return err
		}
		if state.Alerts != nil {
			c.alerts = state.Alerts
		}
		c.order = state.Order
		c.deliv = state.Deliveries
		for i := range c.deliv {
			if c.deliv[i].Status == "pending" {
				c.deliv[i].Status = "failed"
				c.deliv[i].Error = "interrupted by restart"
			}
		}
		for key, id := range state.Active {
			if a := c.alerts[id]; a != nil {
				c.conds[key] = &condState{activeID: id, failing: true, since: a.StartedAt}
			}
		}
	}
	rows, err := db.Query("SELECT body FROM (SELECT at,body FROM samples ORDER BY at DESC LIMIT ?) ORDER BY at", c.MaxSamples)
	if err != nil {
		return err
	}
	for rows.Next() {
		if err = rows.Scan(&b); err != nil {
			rows.Close()
			return err
		}
		var s Sample
		if err = json.Unmarshal(b, &s); err != nil {
			rows.Close()
			return err
		}
		c.samples = append(c.samples, s)
		c.lastSampleAt = s.At
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	rows, err = db.Query("SELECT tier,at,body FROM buckets")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var tier string
		var at int64
		var v Bucket
		if err = rows.Scan(&tier, &at, &b); err != nil {
			return err
		}
		if err = json.Unmarshal(b, &v); err != nil {
			return err
		}
		switch tier {
		case "m":
			c.minutes[at] = &v
		case "h":
			c.hours[at] = &v
		case "d":
			c.days[at] = &v
		}
	}
	return rows.Err()
}
