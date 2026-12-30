// Package telemetry implements bounded sampling, traffic rollups, alert
// evaluation and non-blocking notification delivery for the management
// console. Collection never blocks forwarding.
package telemetry

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// DeviceStatus is the per-device input to one observation.
type DeviceStatus struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	GroupID     string `json:"groupId"`
	Enabled     bool   `json:"enabled"`
	Onboarded   bool   `json:"onboarded"`
	Maintenance bool   `json:"maintenance"`
	Online      bool   `json:"online"`
	Paused      bool   `json:"paused"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
}

// EntryStatus is the per-entry input to one observation.
type EntryStatus struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DeviceID     string `json:"deviceId"`
	RuleID       string `json:"ruleId"`
	Port         int    `json:"port"`
	Paused       bool   `json:"paused"`
	Maintenance  bool   `json:"maintenance"`
	DeviceOnline bool   `json:"deviceOnline"`
	Listening    bool   `json:"listening"`
	ResultCode   string `json:"resultCode,omitempty"`
}

// ResultEvent is a closed connection record used for pairing metrics.
type ResultEvent struct {
	Ref        string    `json:"ref"`
	ClosedAt   time.Time `json:"closedAt"`
	AcceptedAt time.Time `json:"acceptedAt"`
	ReadyAt    time.Time `json:"readyAt"`
	State      string    `json:"state"`
	Code       string    `json:"code"`
	DeviceID   string    `json:"deviceId"`
	RuleID     string    `json:"ruleId"`
}

// ExpiryItem is an authorization or certificate expiry observation.
type ExpiryItem struct {
	Kind      string    `json:"kind"` // device | entry | access_cert | admin_cert | client_cert
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Observation is one shared sampling input (every 5 seconds).
type Observation struct {
	Incremental       bool
	At                time.Time
	Online            int
	Paused            int
	Offline           int
	Disabled          int
	Active            int
	Pending           int
	Queued            int
	MaxSessions       int
	MaxQueued         int
	FDUsed            int
	FDBudget          int
	StoragePct        float64
	BytesUpTotal      int64
	BytesDownTotal    int64
	DataGap           bool
	Devices           []DeviceStatus
	Entries           []EntryStatus
	Expiries          []ExpiryItem
	Results           []ResultEvent
	DailyUsageBytes   int64
	MonthlyUsageBytes int64
	UsageDailyLimit   int64
	UsageMonthlyLimit int64
}

// Sample is one traffic/state sample.
type Sample struct {
	At          time.Time `json:"at"`
	Active      int       `json:"active"`
	Pending     int       `json:"pending"`
	Queued      int       `json:"queued"`
	BytesUp     int64     `json:"bytesUp"`
	BytesDown   int64     `json:"bytesDown"`
	RateUpBps   float64   `json:"rateUpBps"`
	RateDownBps float64   `json:"rateDownBps"`
	DataGap     bool      `json:"dataGap,omitempty"`
}

// Bucket is an aggregated traffic bucket.
type Bucket struct {
	Start          time.Time `json:"start"`
	BytesUp        int64     `json:"bytesUp"`
	BytesDown      int64     `json:"bytesDown"`
	PeakActive     int       `json:"peakActive"`
	PeakPending    int       `json:"peakPending"`
	PeakQueued     int       `json:"peakQueued"`
	MaxRateUpBps   float64   `json:"maxRateUpBps"`
	MaxRateDownBps float64   `json:"maxRateDownBps"`
	Samples        int       `json:"samples"`
	DataGap        bool      `json:"dataGap,omitempty"`
	PairAttempts   int       `json:"pairAttempts,omitempty"`
	PairFailures   int       `json:"pairFailures,omitempty"`
	PairCanceled   int       `json:"pairCanceled,omitempty"`
	ACLRejects     int       `json:"aclRejects,omitempty"`
}

// TrafficSummary aggregates a traffic query.
type TrafficSummary struct {
	From           time.Time `json:"from"`
	To             time.Time `json:"to"`
	BytesUp        int64     `json:"bytesUp"`
	BytesDown      int64     `json:"bytesDown"`
	PeakActive     int       `json:"peakActive"`
	PeakQueued     int       `json:"peakQueued"`
	MaxRateUpBps   float64   `json:"maxRateUpBps"`
	MaxRateDownBps float64   `json:"maxRateDownBps"`
	PairAttempts   int       `json:"pairAttempts"`
	PairFailures   int       `json:"pairFailures"`
	PairCanceled   int       `json:"pairCanceled"`
	ACLRejects     int       `json:"aclRejects"`
	PairSuccessPct float64   `json:"pairSuccessPct"`
	PairP50Ms      float64   `json:"pairP50Ms"`
	PairP95Ms      float64   `json:"pairP95Ms"`
	HasSamples     bool      `json:"hasSamples"`
	DataGap        bool      `json:"dataGap,omitempty"`
}

// TrafficResult is returned by Traffic queries.
type TrafficResult struct {
	Summary TrafficSummary `json:"summary"`
	Series  []Bucket       `json:"series"`
}

// Alert is one alert lifecycle record.
type Alert struct {
	ID            string    `json:"id"`
	RuleID        string    `json:"ruleId"`
	Name          string    `json:"name"`
	Metric        string    `json:"metric"`
	Severity      string    `json:"severity"`
	Scope         string    `json:"scope"`
	Target        string    `json:"target,omitempty"`
	Status        string    `json:"status"` // firing | acknowledged | silenced | resolved
	Message       string    `json:"message"`
	Value         float64   `json:"value,omitempty"`
	StartedAt     time.Time `json:"startedAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
	AckBy         string    `json:"ackBy,omitempty"`
	AckAt         time.Time `json:"ackAt,omitempty"`
	Assignee      string    `json:"assignee,omitempty"`
	SilenceReason string    `json:"silenceReason,omitempty"`
	SilencedUntil time.Time `json:"silencedUntil,omitempty"`
	ResolvedAt    time.Time `json:"resolvedAt,omitempty"`
}

// Delivery is one notification delivery record.
type Delivery struct {
	ID         string    `json:"id"`
	AlertID    string    `json:"alertId"`
	Channel    string    `json:"channel"`
	Event      string    `json:"event"`  // firing | resolved | test
	Status     string    `json:"status"` // pending | delivered | failed
	Attempts   int       `json:"attempts"`
	StatusCode int       `json:"statusCode,omitempty"`
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	FinishedAt time.Time `json:"finishedAt,omitempty"`
}

// ChannelConfig is a host-preconfigured webhook channel. The URL and secret
// are never exposed to browsers.
type ChannelConfig struct {
	ID     string
	Name   string
	URL    string
	Secret string
}

type condState struct {
	failing  bool
	since    time.Time
	okSince  time.Time
	value    float64
	message  string
	activeID string
}

// Collector owns telemetry samples, alert evaluation and delivery state.
type Collector struct {
	mu  sync.Mutex
	now func() time.Time

	samples []Sample
	minutes map[int64]*Bucket
	hours   map[int64]*Bucket
	days    map[int64]*Bucket

	lastSampleAt  time.Time
	lastCumUp     int64
	lastCumDown   int64
	hasCum        bool
	lastResultAt  time.Time
	pairLatencies []float64

	rules    map[string]*Rule
	conds    map[string]*condState
	alerts   map[string]*Alert
	order    []string
	alertSeq uint64

	channels map[string]ChannelConfig
	deliv    []Delivery
	delivSeq uint64

	UsageDailyLimit   int64
	UsageMonthlyLimit int64
	MaxSamples        int
}

// Rule mirrors the editable alert rule fields used by the evaluator.
type Rule struct {
	ID          string
	Name        string
	Metric      string
	Enabled     bool
	Severity    string
	Scope       string
	Target      string
	Threshold   float64
	DurationSec int
	RecoverySec int
	Channels    []string
}

// New creates a Collector.
func New(now func() time.Time) *Collector {
	if now == nil {
		now = time.Now
	}
	return &Collector{
		now:     now,
		minutes: map[int64]*Bucket{}, hours: map[int64]*Bucket{}, days: map[int64]*Bucket{},
		rules: map[string]*Rule{}, conds: map[string]*condState{}, alerts: map[string]*Alert{},
		channels: map[string]ChannelConfig{}, MaxSamples: 720,
	}
}

// SetRules replaces the alert rule set.
func (c *Collector) SetRules(rules []Rule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rules = make(map[string]*Rule, len(rules))
	for i := range rules {
		r := rules[i]
		cp := r
		c.rules[r.ID] = &cp
	}
}

// SetChannels installs the host-preconfigured notification channels.
func (c *Collector) SetChannels(chs []ChannelConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.channels = make(map[string]ChannelConfig, len(chs))
	for _, ch := range chs {
		c.channels[ch.ID] = ch
	}
}

// Channels returns sanitised channel definitions (id/name only).
func (c *Collector) Channels() []ChannelConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]ChannelConfig, 0, len(c.channels))
	for _, ch := range c.channels {
		out = append(out, ChannelConfig{ID: ch.ID, Name: ch.Name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func randID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func bucketFor(m map[int64]*Bucket, key int64, t time.Time) *Bucket {
	b := m[key]
	if b == nil {
		b = &Bucket{Start: t}
		m[key] = b
	}
	return b
}

func addToBucket(b *Bucket, s Sample, dt float64) {
	b.BytesUp += s.BytesUp
	b.BytesDown += s.BytesDown
	if s.Active > b.PeakActive {
		b.PeakActive = s.Active
	}
	if s.Pending > b.PeakPending {
		b.PeakPending = s.Pending
	}
	if s.Queued > b.PeakQueued {
		b.PeakQueued = s.Queued
	}
	if s.RateUpBps > b.MaxRateUpBps {
		b.MaxRateUpBps = s.RateUpBps
	}
	if s.RateDownBps > b.MaxRateDownBps {
		b.MaxRateDownBps = s.RateDownBps
	}
	b.Samples++
	if s.DataGap {
		b.DataGap = true
	}
	_ = dt
}

// Observe processes one sample: traffic rollups, pairing metrics and alerts.
func (c *Collector) Observe(obs Observation) {
	now := obs.At
	if now.IsZero() {
		now = c.now()
	}
	now = now.UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	// ---- traffic deltas and rates ----
	var deltaUp, deltaDown int64
	var rateUp, rateDown float64
	dataGap := obs.DataGap
	if c.hasCum || obs.Incremental {
		if obs.Incremental {
			c.lastCumUp = 0
			c.lastCumDown = 0
		}
		if obs.BytesUpTotal >= c.lastCumUp {
			deltaUp = obs.BytesUpTotal - c.lastCumUp
		} else {
			dataGap = true
		}
		if obs.BytesDownTotal >= c.lastCumDown {
			deltaDown = obs.BytesDownTotal - c.lastCumDown
		} else {
			dataGap = true
		}
		dt := now.Sub(c.lastSampleAt).Seconds()
		if dt > 0 && !c.lastSampleAt.IsZero() {
			rateUp = float64(deltaUp) / dt
			rateDown = float64(deltaDown) / dt
		}
		if dt > 15 && !c.lastSampleAt.IsZero() {
			dataGap = true
		}
	}
	if !c.lastSampleAt.IsZero() && now.Sub(c.lastSampleAt) > 30*time.Second {
		c.raiseDataGapLocked(now, now.Sub(c.lastSampleAt))
	}
	c.lastCumUp = obs.BytesUpTotal
	c.lastCumDown = obs.BytesDownTotal
	c.hasCum = true
	c.lastSampleAt = now

	sample := Sample{
		At: now, Active: obs.Active, Pending: obs.Pending, Queued: obs.Queued,
		BytesUp: deltaUp, BytesDown: deltaDown,
		RateUpBps: rateUp, RateDownBps: rateDown, DataGap: dataGap,
	}
	c.samples = append(c.samples, sample)
	if len(c.samples) > c.MaxSamples {
		c.samples = append([]Sample(nil), c.samples[len(c.samples)-c.MaxSamples:]...)
	}
	minKey := now.Truncate(time.Minute).Unix()
	hrKey := now.Truncate(time.Hour).Unix()
	dayKey := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()
	addToBucket(bucketFor(c.minutes, minKey, now.Truncate(time.Minute)), sample, 0)
	addToBucket(bucketFor(c.hours, hrKey, now.Truncate(time.Hour)), sample, 0)
	addToBucket(bucketFor(c.days, dayKey, time.Unix(dayKey, 0).UTC()), sample, 0)
	c.pruneBucketsLocked(now)

	// ---- pairing metrics from newly closed connections ----
	var newResults []ResultEvent
	for _, r := range obs.Results {
		if r.ClosedAt.IsZero() {
			continue
		}
		if r.ClosedAt.After(c.lastResultAt) {
			newResults = append(newResults, r)
		}
	}
	if len(newResults) > 0 {
		var maxT time.Time
		attempts, failures, canceled, aclRejects := 0, 0, 0, 0
		for _, r := range newResults {
			if r.ClosedAt.After(maxT) {
				maxT = r.ClosedAt
			}
			switch r.Code {
			case "ACL_DENIED", "BLOCKED", "ENTRY_PAUSED", "ENTRY_EXPIRED", "DEVICE_UNAVAILABLE", "DEVICE_EXPIRED", "MAINTENANCE", "PORT_DENIED":
				aclRejects++
				continue
			case "QUOTA_EXCEEDED", "QUEUE_FULL":
				continue
			case "ADMIN_DISCONNECT", "ADMIN_CANCEL", "ADMIN_CANCEL_QUEUE":
				canceled++
			}
			if !r.ReadyAt.IsZero() {
				attempts++
				lat := float64(r.ReadyAt.Sub(r.AcceptedAt).Milliseconds())
				if lat < 0 {
					lat = 0
				}
				c.pairLatencies = append(c.pairLatencies, lat)
			}
			isFailure := false
			switch r.Code {
			case "PAIR_TIMEOUT", "OPEN_QUEUE_FULL", "OPEN_ERROR", "IO_ERROR", "TICKET_INVALID", "PAIR_FAILED", "QUEUE_TIMEOUT":
				isFailure = true
			}
			if isFailure {
				attempts++
				failures++
			}
		}
		if len(c.pairLatencies) > 2000 {
			c.pairLatencies = c.pairLatencies[len(c.pairLatencies)-2000:]
		}
		if attempts > 0 {
			for _, b := range []*Bucket{bucketFor(c.minutes, minKey, now.Truncate(time.Minute)), bucketFor(c.hours, hrKey, now.Truncate(time.Hour)), bucketFor(c.days, dayKey, time.Unix(dayKey, 0).UTC())} {
				b.PairAttempts += attempts
				b.PairFailures += failures
				b.PairCanceled += canceled
				b.ACLRejects += aclRejects
			}
		}
		c.lastResultAt = maxT
	}

	// ---- alert evaluation ----
	c.evalAlertsLocked(obs, now)
}

func (c *Collector) pruneBucketsLocked(now time.Time) {
	cutMin := now.AddDate(0, 0, -7).Unix()
	for k := range c.minutes {
		if k < cutMin {
			delete(c.minutes, k)
		}
	}
	cutHr := now.AddDate(0, 0, -90).Unix()
	for k := range c.hours {
		if k < cutHr {
			delete(c.hours, k)
		}
	}
	cutDay := now.AddDate(-1, 0, 0).Unix()
	for k := range c.days {
		if k < cutDay {
			delete(c.days, k)
		}
	}
}

func (c *Collector) raiseDataGapLocked(now time.Time, gap time.Duration) {
	rule := c.rules["usage-collect"]
	if rule == nil || !rule.Enabled {
		return
	}
	key := rule.ID + "|data_gap"
	st := c.conds[key]
	if st == nil {
		st = &condState{}
		c.conds[key] = st
	}
	if !st.failing {
		st.failing = true
		st.since = now
	}
	st.message = fmt.Sprintf("持续 %s 无采样，存在数据缺口", gap.Round(time.Second))
	st.value = gap.Seconds()
	if st.activeID == "" && now.Sub(st.since) >= time.Duration(rule.DurationSec)*time.Second {
		c.openAlertLocked(rule, key, "data_gap", st, now)
	}
	// A new sample also clears the condition immediately after recording gap.
	st.failing = false
	st.okSince = now
	if st.activeID != "" {
		c.resolveAlertLocked(key, st, now)
	}
}

func metricRule(c *Collector, metric string) *Rule {
	for _, r := range c.rules {
		if r.Metric == metric && r.Enabled {
			return r
		}
	}
	return nil
}

type condition struct {
	target  string
	failing bool
	value   float64
	message string
}

func (c *Collector) evalRuleConditionLocked(rule *Rule, conds []condition, now time.Time) {
	seen := map[string]bool{}
	for _, cond := range conds {
		key := rule.ID + "|" + cond.target
		seen[key] = true
		st := c.conds[key]
		if st == nil {
			st = &condState{}
			c.conds[key] = st
		}
		if cond.failing {
			st.okSince = time.Time{}
			if !st.failing {
				st.failing = true
				st.since = now
			}
			st.value = cond.value
			st.message = cond.message
			dur := time.Duration(rule.DurationSec) * time.Second
			if st.activeID == "" && now.Sub(st.since) >= dur {
				wasSilenced := c.isSilencedLocked(cond.target, now)
				c.openAlertLocked(rule, key, cond.target, st, now)
				if wasSilenced {
					// Silence suppresses notification but not the alert record.
				}
			} else if id := st.activeID; id != "" {
				if a := c.alerts[id]; a != nil && a.Status != "resolved" {
					a.Message = cond.message
					a.Value = cond.value
					a.UpdatedAt = now
				}
			}
		} else {
			if st.failing {
				st.failing = false
				st.okSince = now
			}
			if st.activeID != "" {
				rec := time.Duration(rule.RecoverySec) * time.Second
				if rec <= 0 || (!st.okSince.IsZero() && now.Sub(st.okSince) >= rec) {
					c.resolveAlertLocked(key, st, now)
				}
			}
		}
	}
	// Conditions that disappeared from the current observation are no longer
	// failing (e.g., deleted devices/entries).
	for key, st := range c.conds {
		if !strings.HasPrefix(key, rule.ID+"|") || seen[key] {
			continue
		}
		if st.failing {
			st.failing = false
			st.okSince = now
		}
		if st.activeID != "" && (rule.RecoverySec <= 0 || now.Sub(st.okSince) >= time.Duration(rule.RecoverySec)*time.Second) {
			c.resolveAlertLocked(key, st, now)
		}
	}
}

func (c *Collector) isSilencedLocked(target string, now time.Time) bool {
	for _, a := range c.alerts {
		if a.Target == target && a.Status == "silenced" && a.SilencedUntil.After(now) {
			return true
		}
	}
	return false
}

func (c *Collector) openAlertLocked(rule *Rule, key, target string, st *condState, now time.Time) {
	c.alertSeq++
	a := &Alert{
		ID: randID("alrt_"), RuleID: rule.ID, Name: rule.Name, Metric: rule.Metric,
		Severity: rule.Severity, Scope: rule.Scope, Target: target, Status: "firing",
		Message: st.message, Value: st.value, StartedAt: now, UpdatedAt: now,
	}
	c.alerts[a.ID] = a
	c.order = append(c.order, a.ID)
	if len(c.order) > 500 {
		old := c.order[0]
		c.order = c.order[1:]
		delete(c.alerts, old)
	}
	st.activeID = a.ID
	if a.Metric == "security_event" {
		a.Status = "acknowledged"
	}
	c.notifyLocked(a, "firing", rule.Channels)
}

func (c *Collector) resolveAlertLocked(key string, st *condState, now time.Time) {
	id := st.activeID
	st.activeID = ""
	if id == "" {
		return
	}
	a := c.alerts[id]
	if a == nil || a.Status == "resolved" {
		return
	}
	a.Status = "resolved"
	a.ResolvedAt = now
	a.UpdatedAt = now
	var chs []string
	if r := c.rules[a.RuleID]; r != nil {
		chs = r.Channels
	}
	c.notifyLocked(a, "resolved", chs)
}

func (c *Collector) evalAlertsLocked(obs Observation, now time.Time) {
	// Device offline & heartbeat paused.
	if rule := metricRule(c, "device_offline"); rule != nil {
		var conds []condition
		for _, d := range obs.Devices {
			if !d.Enabled || !d.Onboarded || d.Maintenance || d.Online {
				continue
			}
			conds = append(conds, condition{target: "device:" + d.ID, failing: true, value: 1, message: fmt.Sprintf("设备 %s 离线", displayName(d.Name, d.ID))})
		}
		c.evalRuleConditionLocked(rule, conds, now)
	}
	if rule := metricRule(c, "heartbeat_paused"); rule != nil {
		var conds []condition
		for _, d := range obs.Devices {
			if !d.Online || !d.Paused || !d.Enabled || d.Maintenance {
				continue
			}
			conds = append(conds, condition{target: "device:" + d.ID, failing: true, value: 1, message: fmt.Sprintf("设备 %s 心跳暂停", displayName(d.Name, d.ID))})
		}
		c.evalRuleConditionLocked(rule, conds, now)
	}
	if rule := metricRule(c, "entry_unavailable"); rule != nil {
		var conds []condition
		for _, e := range obs.Entries {
			if e.Paused || e.Maintenance || !e.DeviceOnline || e.Listening {
				continue
			}
			code := e.ResultCode
			if code == "" {
				code = "NOT_LISTENING"
			}
			conds = append(conds, condition{target: "entry:" + e.ID, failing: true, value: 1, message: fmt.Sprintf("入口 %s 未监听（%s）", displayName(e.Name, e.ID), code)})
		}
		// Immediate failure code handling: use zero-duration override for
		// failed bound entries by temporarily evaluating with no wait.
		c.evalRuleConditionWithImmediateLocked(rule, conds, now)
	}
	if rule := metricRule(c, "resource_usage"); rule != nil {
		pct := 0.0
		if obs.FDBudget > 0 {
			pct = float64(obs.FDUsed) / float64(obs.FDBudget) * 100
		}
		if obs.StoragePct > pct {
			pct = obs.StoragePct
		}
		if obs.MaxSessions > 0 {
			p := float64(obs.Active+obs.Pending) / float64(obs.MaxSessions) * 100
			if p > pct {
				pct = p
			}
		}
		failing := rule.Threshold > 0 && pct >= rule.Threshold
		msg := fmt.Sprintf("资源使用率达到 %.1f%%（阈值 %.1f%%）", pct, rule.Threshold)
		c.evalRuleConditionLocked(rule, []condition{{target: "node", failing: failing, value: pct, message: msg}}, now)
	}
	if rule := metricRule(c, "pair_failure"); rule != nil {
		// Evaluate the last 5 minutes from buckets.
		cut := now.Add(-5 * time.Minute)
		attempts, failures := 0, 0
		for _, b := range c.minutes {
			if !b.Start.Before(cut) {
				attempts += b.PairAttempts
				failures += b.PairFailures
			}
		}
		rate := 0.0
		if attempts > 0 {
			rate = float64(failures) / float64(attempts) * 100
		}
		failing := attempts >= 20 && rate >= rule.Threshold
		msg := fmt.Sprintf("配对失败率 %.1f%%（%d/%d）", rate, failures, attempts)
		if attempts < 20 {
			msg = fmt.Sprintf("样本不足，待观察（%d 次）", attempts)
		}
		c.evalRuleConditionLocked(rule, []condition{{target: "node", failing: failing, value: rate, message: msg}}, now)
	}
	if rule := metricRule(c, "expiry"); rule != nil {
		thresholdDays := rule.Threshold
		if thresholdDays <= 0 {
			thresholdDays = 30
		}
		var conds []condition
		for _, ex := range obs.Expiries {
			if ex.ExpiresAt.IsZero() {
				continue
			}
			days := ex.ExpiresAt.Sub(now).Hours() / 24
			if days > thresholdDays {
				continue
			}
			cond := fmt.Sprintf("%s %s 将在 %.1f 天内到期", kindName(ex.Kind), displayName(ex.Name, ex.ID), days)
			if days < 0 {
				cond = fmt.Sprintf("%s %s 已过期", kindName(ex.Kind), displayName(ex.Name, ex.ID))
			}
			conds = append(conds, condition{target: ex.Kind + ":" + ex.ID, failing: true, value: days, message: cond})
		}
		c.evalRuleConditionLocked(rule, conds, now)
	}
	if rule := metricRule(c, "usage_collect"); rule != nil {
		var conds []condition
		if obs.UsageDailyLimit > 0 && obs.DailyUsageBytes >= obs.UsageDailyLimit {
			conds = append(conds, condition{target: "usage:day", failing: true, value: float64(obs.DailyUsageBytes), message: fmt.Sprintf("日用量 %d GiB 达到阈值", obs.DailyUsageBytes>>30)})
		}
		if obs.UsageMonthlyLimit > 0 && obs.MonthlyUsageBytes >= obs.UsageMonthlyLimit {
			conds = append(conds, condition{target: "usage:month", failing: true, value: float64(obs.MonthlyUsageBytes), message: fmt.Sprintf("月用量 %d GiB 达到阈值", obs.MonthlyUsageBytes>>30)})
		}
		c.evalRuleConditionLocked(rule, conds, now)
	}
}

func (c *Collector) evalRuleConditionWithImmediateLocked(rule *Rule, conds []condition, now time.Time) {
	// Immediate variants for listeners that exited unexpectedly are already
	// represented by ResultCode != ""; shorten their wait to zero by opening
	// alerts directly, otherwise use the normal duration.
	var delayed, immediate []condition
	for _, cond := range conds {
		if strings.Contains(cond.message, "LISTENER_FAILED") || strings.Contains(cond.message, "PORT_IN_USE") {
			immediate = append(immediate, cond)
		} else {
			delayed = append(delayed, cond)
		}
	}
	if len(immediate) > 0 {
		r := *rule
		r.DurationSec = 0
		c.evalRuleConditionLocked(&r, immediate, now)
	}
	c.evalRuleConditionLocked(rule, delayed, now)
}

func displayName(name, id string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	return id
}

func kindName(kind string) string {
	switch kind {
	case "device":
		return "设备授权"
	case "entry":
		return "入口"
	case "access_cert":
		return "接入证书"
	case "admin_cert":
		return "管理证书"
	case "client_cert":
		return "管理员客户端证书"
	}
	return kind
}

// ---- notification delivery ----

func (c *Collector) notifyLocked(a *Alert, event string, channels []string) {
	c.delivSeq++
	d := Delivery{
		ID: fmt.Sprintf("dlv_%d", c.delivSeq), AlertID: a.ID, Channel: "inapp", Event: event,
		Status: "delivered", Attempts: 1, CreatedAt: c.now().UTC(), FinishedAt: c.now().UTC(),
	}
	c.deliv = append(c.deliv, d)
	if len(c.deliv) > 1000 {
		c.deliv = append([]Delivery(nil), c.deliv[len(c.deliv)-1000:]...)
	}
	if a.Status == "silenced" && a.SilencedUntil.After(c.now()) {
		return
	}
	seen := map[string]bool{"inapp": true}
	for _, chID := range channels {
		if seen[chID] || chID == "" {
			continue
		}
		seen[chID] = true
		c.delivSeq++
		rec := &Delivery{
			ID: fmt.Sprintf("dlv_%d", c.delivSeq), AlertID: a.ID, Channel: chID, Event: event,
			Status: "pending", CreatedAt: c.now().UTC(),
		}
		c.deliv = append(c.deliv, *rec)
		idx := len(c.deliv) - 1
		if len(c.deliv) > 1000 {
			c.deliv = append([]Delivery(nil), c.deliv[len(c.deliv)-1000:]...)
			idx = len(c.deliv) - 1
		}
		ch, ok := c.channels[chID]
		if !ok || ch.URL == "" {
			c.deliv[idx].Status = "failed"
			c.deliv[idx].Error = "channel_not_configured"
			c.deliv[idx].FinishedAt = c.now().UTC()
			continue
		}
		payload, _ := json.Marshal(map[string]any{
			"event": event, "id": a.ID, "name": a.Name, "severity": a.Severity,
			"message": a.Message, "target": a.Target, "startedAt": a.StartedAt,
			"resolvedAt": a.ResolvedAt, "at": c.now().UTC(),
		})
		delivID := c.deliv[idx].ID
		go c.deliver(delivID, ch, payload)
	}
}

func (c *Collector) deliver(deliveryID string, ch ChannelConfig, payload []byte) {
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodPost, ch.URL, strings.NewReader(string(payload)))
	status := 0
	attempts := 0
	var errMsg string
	for attempt := 1; attempt <= 3; attempt++ {
		attempts = attempt
		req, err = http.NewRequest(http.MethodPost, ch.URL, strings.NewReader(string(payload)))
		if err != nil {
			errMsg = err.Error()
			break
		}
		req.Header.Set("Content-Type", "application/json")
		if ch.Secret != "" {
			mac := hmac.New(sha256.New, []byte(ch.Secret))
			mac.Write(payload)
			req.Header.Set("X-YeeBox-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			errMsg = doErr.Error()
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		status = resp.StatusCode
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			errMsg = ""
			break
		}
		errMsg = fmt.Sprintf("http_status_%d", resp.StatusCode)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.deliv {
		if c.deliv[i].ID == deliveryID {
			c.deliv[i].Attempts = attempts
			c.deliv[i].StatusCode = status
			c.deliv[i].FinishedAt = c.now().UTC()
			if errMsg == "" && status >= 200 && status < 300 {
				c.deliv[i].Status = "delivered"
			} else {
				c.deliv[i].Status = "failed"
				c.deliv[i].Error = sanitizeErr(errMsg)
			}
			return
		}
	}
}

func sanitizeErr(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	if strings.Contains(strings.ToLower(s), "password") || strings.Contains(strings.ToLower(s), "secret") {
		return "delivery_failed"
	}
	return s
}

// Deliveries returns delivery records newest first.
func (c *Collector) Deliveries(limit int) []Delivery {
	c.mu.Lock()
	defer c.mu.Unlock()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	n := len(c.deliv)
	if n > limit {
		n = limit
	}
	out := make([]Delivery, 0, n)
	for i := len(c.deliv) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, c.deliv[i])
	}
	return out
}

// TestChannel sends a test message through a configured channel and records a
// delivery attempt. Target URLs cannot be supplied by the caller.
func (c *Collector) TestChannel(channelID string) (Delivery, error) {
	c.mu.Lock()
	ch, ok := c.channels[channelID]
	if !ok {
		c.mu.Unlock()
		return Delivery{}, fmt.Errorf("unknown channel %q", channelID)
	}
	payload, _ := json.Marshal(map[string]any{"event": "test", "message": "YeeBox notification test", "at": c.now().UTC()})
	c.delivSeq++
	d := Delivery{ID: fmt.Sprintf("dlv_%d", c.delivSeq), Channel: channelID, Event: "test", Status: "pending", CreatedAt: c.now().UTC()}
	c.deliv = append(c.deliv, d)
	if len(c.deliv) > 1000 {
		c.deliv = c.deliv[len(c.deliv)-1000:]
	}
	c.mu.Unlock()
	if ch.URL == "" || !strings.HasPrefix(ch.URL, "https://") {
		c.mu.Lock()
		c.updateDeliveryLocked(d.ID, "failed", 0, 0, "invalid_channel_url")
		c.mu.Unlock()
		return d, fmt.Errorf("channel %q is not configured with an https URL", channelID)
	}
	go c.deliver(d.ID, ch, payload)
	return d, nil
}

func (c *Collector) updateDeliveryLocked(id, status string, attempts, code int, errMsg string) {
	for i := range c.deliv {
		if c.deliv[i].ID == id {
			c.deliv[i].Status = status
			c.deliv[i].Attempts = attempts
			c.deliv[i].StatusCode = code
			c.deliv[i].Error = errMsg
			c.deliv[i].FinishedAt = c.now().UTC()
			return
		}
	}
}

// ---- alert actions & queries ----

// Alerts returns alerts newest first filtered by status/severity.
func (c *Collector) Alerts(status, severity string, limit int) []Alert {
	c.mu.Lock()
	defer c.mu.Unlock()
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	out := []Alert{}
	for i := len(c.order) - 1; i >= 0 && len(out) < limit; i-- {
		a := c.alerts[c.order[i]]
		if a == nil {
			continue
		}
		if status != "" && a.Status != status {
			continue
		}
		if severity != "" && a.Severity != severity {
			continue
		}
		out = append(out, *a)
	}
	return out
}

// AlertByID returns one alert copy.
func (c *Collector) AlertByID(id string) (Alert, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.alerts[id]
	if a == nil {
		return Alert{}, false
	}
	return *a, true
}

// Ack marks an alert acknowledged.
func (c *Collector) Ack(id, by string, now time.Time) (Alert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.alerts[id]
	if a == nil {
		return Alert{}, fmt.Errorf("alert not found")
	}
	if a.Status == "resolved" {
		return *a, fmt.Errorf("alert already resolved")
	}
	a.Status = "acknowledged"
	a.AckBy = by
	a.AckAt = now.UTC()
	a.UpdatedAt = now.UTC()
	return *a, nil
}

// Assign changes an alert assignee.
func (c *Collector) Assign(id, assignee string, now time.Time) (Alert, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.alerts[id]
	if a == nil {
		return Alert{}, fmt.Errorf("alert not found")
	}
	a.Assignee = assignee
	a.UpdatedAt = now.UTC()
	return *a, nil
}

// Silence silences an alert until the given deadline with a mandatory reason.
func (c *Collector) Silence(id, reason string, until time.Time, now time.Time) (Alert, error) {
	if strings.TrimSpace(reason) == "" {
		return Alert{}, fmt.Errorf("silence reason is required")
	}
	if !until.After(now) {
		return Alert{}, fmt.Errorf("silence deadline must be in the future")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.alerts[id]
	if a == nil {
		return Alert{}, fmt.Errorf("alert not found")
	}
	if a.Status == "resolved" {
		return *a, fmt.Errorf("alert already resolved")
	}
	a.Status = "silenced"
	a.SilenceReason = reason
	a.SilencedUntil = until.UTC()
	a.UpdatedAt = now.UTC()
	return *a, nil
}

// ActiveCount returns the number of non-resolved alerts.
func (c *Collector) ActiveCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, a := range c.alerts {
		if a.Status != "resolved" {
			n++
		}
	}
	return n
}

// LastSampleAt returns the last sample time.
func (c *Collector) LastSampleAt() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastSampleAt
}

// Samples returns recent samples oldest-first.
func (c *Collector) Samples() []Sample {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Sample(nil), c.samples...)
}

func maxBucket(a, b *Bucket) *Bucket {
	if b == nil {
		return a
	}
	if a == nil {
		cp := *b
		return &cp
	}
	a.BytesUp += b.BytesUp
	a.BytesDown += b.BytesDown
	if b.PeakActive > a.PeakActive {
		a.PeakActive = b.PeakActive
	}
	if b.PeakPending > a.PeakPending {
		a.PeakPending = b.PeakPending
	}
	if b.PeakQueued > a.PeakQueued {
		a.PeakQueued = b.PeakQueued
	}
	if b.MaxRateUpBps > a.MaxRateUpBps {
		a.MaxRateUpBps = b.MaxRateUpBps
	}
	if b.MaxRateDownBps > a.MaxRateDownBps {
		a.MaxRateDownBps = b.MaxRateDownBps
	}
	a.Samples += b.Samples
	a.DataGap = a.DataGap || b.DataGap
	a.PairAttempts += b.PairAttempts
	a.PairFailures += b.PairFailures
	a.PairCanceled += b.PairCanceled
	a.ACLRejects += b.ACLRejects
	return a
}

// Traffic returns aggregated traffic for a named range ("1h", "24h", "7d",
// "30d") or a custom [from,to] span.
func (c *Collector) Traffic(rangeName string, from, to time.Time, now time.Time) TrafficResult {
	if now.IsZero() {
		now = c.now().UTC()
	}
	var span time.Duration
	switch rangeName {
	case "", "1h":
		span = time.Hour
	case "24h":
		span = 24 * time.Hour
	case "7d":
		span = 7 * 24 * time.Hour
	case "30d":
		span = 30 * 24 * time.Hour
	case "custom":
		if from.IsZero() || to.IsZero() || !to.After(from) {
			span = time.Hour
			from = now.Add(-span)
			to = now
		} else {
			span = to.Sub(from)
		}
	default:
		span = time.Hour
	}
	if from.IsZero() {
		from = now.Add(-span)
	}
	if to.IsZero() {
		to = now
	}
	if to.Before(from) {
		from, to = to, from
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	res := TrafficResult{Series: []Bucket{}}
	sum := TrafficSummary{From: from.UTC(), To: to.UTC()}
	res.Summary = sum

	aggregated := map[int64]*Bucket{}
	var order []int64
	add := func(start time.Time, b *Bucket) {
		if b == nil || b.Start.Before(from) || b.Start.After(to) {
			return
		}
		k := b.Start.Unix()
		if aggregated[k] == nil {
			order = append(order, k)
			// copy
			cp := *b
			aggregated[k] = &cp
		} else {
			aggregated[k] = maxBucket(aggregated[k], b)
		}
	}
	switch {
	case span <= time.Hour && len(c.samples) > 0 && !to.Before(c.samples[0].At) && !from.Before(c.samples[0].At.Add(-10*time.Second)):
		for i := range c.samples {
			s := c.samples[i]
			if s.At.Before(from) || s.At.After(to) {
				continue
			}
			b := &Bucket{
				Start: s.At, BytesUp: s.BytesUp, BytesDown: s.BytesDown,
				PeakActive: s.Active, PeakPending: s.Pending, PeakQueued: s.Queued,
				MaxRateUpBps: s.RateUpBps, MaxRateDownBps: s.RateDownBps,
				Samples: 1, DataGap: s.DataGap,
			}
			aggregated[s.At.UnixNano()] = b
			order = append(order, s.At.UnixNano())
		}
	case span <= 48*time.Hour:
		for _, b := range c.minutes {
			add(b.Start, b)
		}
	case span <= 14*24*time.Hour:
		for _, b := range c.hours {
			add(b.Start, b)
		}
	default:
		for _, b := range c.days {
			add(b.Start, b)
		}
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	for _, k := range order {
		b := aggregated[k]
		res.Series = append(res.Series, *b)
		sum.BytesUp += b.BytesUp
		sum.BytesDown += b.BytesDown
		if b.PeakActive > sum.PeakActive {
			sum.PeakActive = b.PeakActive
		}
		if b.PeakQueued > sum.PeakQueued {
			sum.PeakQueued = b.PeakQueued
		}
		if b.MaxRateUpBps > sum.MaxRateUpBps {
			sum.MaxRateUpBps = b.MaxRateUpBps
		}
		if b.MaxRateDownBps > sum.MaxRateDownBps {
			sum.MaxRateDownBps = b.MaxRateDownBps
		}
		sum.PairAttempts += b.PairAttempts
		sum.PairFailures += b.PairFailures
		sum.PairCanceled += b.PairCanceled
		sum.ACLRejects += b.ACLRejects
		sum.HasSamples = sum.HasSamples || b.Samples > 0
		sum.DataGap = sum.DataGap || b.DataGap
	}
	if sum.PairAttempts > 0 {
		sum.PairSuccessPct = float64(sum.PairAttempts-sum.PairFailures) / float64(sum.PairAttempts) * 100
	}
	// Pair latency percentiles over retained latencies (window approximation).
	if len(c.pairLatencies) > 0 {
		lat := append([]float64(nil), c.pairLatencies...)
		sort.Float64s(lat)
		sum.PairP50Ms = lat[(len(lat)-1)/2]
		idx := int(float64(len(lat)-1) * 0.95)
		if idx >= len(lat) {
			idx = len(lat) - 1
		}
		sum.PairP95Ms = lat[idx]
	}
	res.Summary = sum
	return res
}

// RaiseSecurityEvent creates or deduplicates a security alert for an event.
// It is used for audit write failure, certificate reload failure, credential
// revocation and similar security-relevant actions.
func (c *Collector) RaiseSecurityEvent(target, message string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rule := metricRule(c, "security_event")
	if rule == nil {
		return
	}
	key := rule.ID + "|" + target
	st := c.conds[key]
	if st == nil {
		st = &condState{}
		c.conds[key] = st
	}
	if st.activeID != "" {
		if a := c.alerts[st.activeID]; a != nil && a.Status != "resolved" {
			a.Message = message
			a.UpdatedAt = now
			return
		}
	}
	st.message = message
	st.value = 1
	c.openAlertLocked(rule, key, target, st, now)
}

// CloseSecurityEvent resolves a security alert once the administrator verifies
// and closes it.
func (c *Collector) CloseSecurityEvent(target string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, st := range c.conds {
		if strings.HasPrefix(key, "security-change|") && strings.HasSuffix(key, target) {
			c.resolveAlertLocked(key, st, now)
		}
	}
}

// ParseWebhookURL validates a protected channel URL (https only).
func ParseWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("webhook URL must be https")
	}
	return nil
}
