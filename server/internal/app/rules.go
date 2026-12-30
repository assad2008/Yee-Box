package app

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"yeebox/server/internal/device"
	"yeebox/server/internal/listener"
	"yeebox/server/internal/policy"
	"yeebox/server/internal/protocol"
	"yeebox/server/internal/session"
)

// ruleEntry is one rule in the last accepted snapshot of a control generation.
type ruleEntry struct {
	desc        protocol.Rule
	result      protocol.RuleResultItem
	rt          *session.Rule
	lst         *listener.Listener
	control     *device.Control
	deviceID    string
	host        string
	serviceType string
	label       string
	tlsName     string
}

// controlSnapshot caches the last accepted RULE_SYNC snapshot for idempotent
// retransmission and generation continuity checks.
type controlSnapshot struct {
	have        bool
	lastRev     uint32
	lastReqID   uint32
	lastBody    []byte
	lastResults []protocol.RuleResultItem
	entries     map[string]*ruleEntry
	order       []string
	updatedAt   time.Time
}

func cloneResult(r protocol.RuleResultItem) protocol.RuleResultItem {
	out := r
	if r.BoundPort != nil {
		p := *r.BoundPort
		out.BoundPort = &p
	}
	return out
}

func cloneResults(in []protocol.RuleResultItem) []protocol.RuleResultItem {
	out := make([]protocol.RuleResultItem, len(in))
	for i, r := range in {
		out[i] = cloneResult(r)
	}
	return out
}

// handleRuleSync implements RULE_SYNC processing (section 9.1): snapshot
// validation, generation rules, idempotent retransmission, per-rule listener
// evaluation and RULE_RESULT ordering. It is called serially from the control
// reader goroutine.
func (a *App) handleRuleSync(c *device.Control, req *protocol.RuleSync, rawBody []byte, reqID uint32) {
	start := a.now()
	a.routerMu.Lock()
	if !c.Active() {
		a.routerMu.Unlock()
		return
	}
	// During graceful shutdown no new listeners are created; report every rule
	// as unavailable while keeping the control alive for heartbeats.
	if a.shuttingDown.Load() {
		results := make([]protocol.RuleResultItem, 0, len(req.Rules))
		for _, r := range req.Rules {
			if c.DomainMode() {
				results = append(results, protocol.RuleResultItem{ID: r.ID, Gen: r.Gen, Code: "DOMAIN_ALLOC_FAILED", Domain: true})
			} else {
				results = append(results, protocol.RuleResultItem{ID: r.ID, Gen: r.Gen, Code: "LISTENER_FAILED", BoundPort: nil})
			}
		}
		a.routerMu.Unlock()
		c.EnqueueRuleResult(reqID, req.Rev, results)
		return
	}

	snap := a.snaps[c.ControlID()]
	if snap != nil && snap.have {
		if req.Rev < snap.lastRev {
			a.routerMu.Unlock()
			c.FailWithError(reqID, "BAD_SNAPSHOT", false, "BAD_SNAPSHOT")
			a.log.Warn("rule_sync_rejected", "event", "rule_sync_rejected",
				"deviceId", c.DeviceID(), "controlId", c.ControlID(), "code", "BAD_SNAPSHOT",
				"reason", "lower_rev", "rev", req.Rev, "lastRev", snap.lastRev)
			return
		}
		if req.Rev == snap.lastRev {
			if reqID == snap.lastReqID && bytes.Equal(rawBody, snap.lastBody) {
				results := cloneResults(snap.lastResults)
				a.routerMu.Unlock()
				c.EnqueueRuleResult(reqID, req.Rev, results)
				a.log.Info("rule_sync_resend", "event", "rule_sync_resend",
					"deviceId", c.DeviceID(), "controlId", c.ControlID(), "rev", req.Rev,
					"durationMs", a.now().Sub(start).Milliseconds())
				return
			}
			a.routerMu.Unlock()
			c.FailWithError(reqID, "BAD_SNAPSHOT", false, "BAD_SNAPSHOT")
			a.log.Warn("rule_sync_rejected", "event", "rule_sync_rejected",
				"deviceId", c.DeviceID(), "controlId", c.ControlID(), "code", "BAD_SNAPSHOT",
				"reason", "same_rev_different_request", "rev", req.Rev)
			return
		}
	}

	limits := c.Limits()
	// 1. Snapshot structure: count, duplicate ids, duplicate ports.
	if len(req.Rules) > limits.MaxRules {
		a.routerMu.Unlock()
		c.FailWithError(reqID, "RULE_LIMIT", false, "RULE_LIMIT")
		a.log.Warn("rule_sync_rejected", "event", "rule_sync_rejected",
			"deviceId", c.DeviceID(), "controlId", c.ControlID(), "code", "RULE_LIMIT",
			"rules", len(req.Rules), "maxRules", limits.MaxRules)
		return
	}
	seenID := make(map[string]struct{}, len(req.Rules))
	seenPort := make(map[int]struct{}, len(req.Rules))
	bad := ""
	for _, r := range req.Rules {
		if _, dup := seenID[r.ID]; dup {
			bad = "duplicate_id"
			break
		}
		seenID[r.ID] = struct{}{}
		if c.DomainMode() != r.IsDomain() {
			bad = "mixed_mode"
			break
		}
		if !c.DomainMode() {
			if _, dup := seenPort[r.RemotePort]; dup {
				bad = "duplicate_port"
				break
			}
			seenPort[r.RemotePort] = struct{}{}
		}
	}
	if bad != "" {
		a.routerMu.Unlock()
		c.FailWithError(reqID, "BAD_SNAPSHOT", false, "BAD_SNAPSHOT")
		a.log.Warn("rule_sync_rejected", "event", "rule_sync_rejected",
			"deviceId", c.DeviceID(), "controlId", c.ControlID(), "code", "BAD_SNAPSHOT",
			"reason", bad, "rev", req.Rev)
		return
	}

	// 2. Generation rules: unchanged rules retain gen and fields; new/changed
	// rules (including retries of rejected rules) must use gen == rev.
	var oldEntries map[string]*ruleEntry
	if snap != nil {
		oldEntries = snap.entries
	}
	if oldEntries == nil {
		oldEntries = map[string]*ruleEntry{}
	}
	for _, r := range req.Rules {
		prev := oldEntries[r.ID]
		unchanged := prev != nil &&
			protocol.NormalizeRuleForCompare(prev.desc) == protocol.NormalizeRuleForCompare(r)
		if unchanged && r.Gen == prev.desc.Gen {
			continue
		}
		if r.Gen != req.Rev {
			bad = "illegal_gen"
			break
		}
	}
	if bad != "" {
		a.routerMu.Unlock()
		c.FailWithError(reqID, "BAD_SNAPSHOT", false, "BAD_SNAPSHOT")
		a.log.Warn("rule_sync_rejected", "event", "rule_sync_rejected",
			"deviceId", c.DeviceID(), "controlId", c.ControlID(), "code", "BAD_SNAPSHOT",
			"reason", "illegal_gen", "rev", req.Rev)
		return
	}

	// 3. Classify unchanged (keep runtime) vs revoked/new/changed.
	type revokeTarget struct {
		lst       *listener.Listener
		rt        *session.Rule
		host      string
		controlID string
		ruleID    string
		gen       uint32
		instance  uint64
	}
	var toRevoke []revokeTarget
	changed := make(map[string]protocol.Rule)
	makeTarget := func(prev *ruleEntry) revokeTarget {
		t := revokeTarget{lst: prev.lst, rt: prev.rt, host: prev.host, controlID: c.ControlID(), ruleID: prev.desc.ID, gen: prev.desc.Gen}
		if prev.rt != nil {
			t.instance = prev.rt.Instance()
		}
		return t
	}
	for _, r := range req.Rules {
		prev := oldEntries[r.ID]
		unchanged := prev != nil &&
			protocol.NormalizeRuleForCompare(prev.desc) == protocol.NormalizeRuleForCompare(r) &&
			r.Gen == prev.desc.Gen
		if unchanged {
			continue
		}
		changed[r.ID] = r
		if prev != nil && (prev.lst != nil || prev.rt != nil) {
			toRevoke = append(toRevoke, makeTarget(prev))
		}
	}
	for id, prev := range oldEntries {
		if _, present := seenID[id]; present {
			continue
		}
		if prev.lst != nil || prev.rt != nil {
			toRevoke = append(toRevoke, makeTarget(prev))
		}
	}

	// Revoke removed/changed rules first so their ports, queues and sessions
	// are released before new listeners bind (atomic port reuse). Domain
	// routes are detached only for this exact generation/instance.
	for _, t := range toRevoke {
		if t.host != "" {
			a.removeDomainRoute(t.host, t.controlID, t.ruleID, t.gen, t.instance)
		}
		if t.lst != nil {
			_ = t.lst.Close()
		}
		if t.rt != nil {
			a.sessions.RemoveRule(t.rt, "STALE_RULE")
		}
	}

	newEntries := make(map[string]*ruleEntry, len(req.Rules))
	order := make([]string, 0, len(req.Rules))
	results := make([]protocol.RuleResultItem, 0, len(req.Rules))
	okCount, failCount := 0, 0
	for _, r := range req.Rules {
		order = append(order, r.ID)
		var entry *ruleEntry
		if _, isChanged := changed[r.ID]; isChanged {
			res, rt, lst := a.evaluateRuleLocked(c, r, limits, start)
			entry = &ruleEntry{
				desc: r, result: res, rt: rt, lst: lst, control: c, deviceID: c.DeviceID(),
				serviceType: r.ServiceType, label: r.Subdomain, tlsName: r.TLSName,
			}
			if res.PublicHost != nil {
				entry.host = *res.PublicHost
			}
			if rt != nil && rt.IsDomain() {
				entry.label = rt.Label()
			}
		} else {
			entry = oldEntries[r.ID]
			if entry == nil {
				// Should be unreachable: treat as new rule failure defensively.
				res, rt, lst := a.evaluateRuleLocked(c, r, limits, start)
				entry = &ruleEntry{desc: r, result: res, rt: rt, lst: lst, control: c, deviceID: c.DeviceID()}
			}
		}
		newEntries[r.ID] = entry
		results = append(results, cloneResult(entry.result))
		if entry.result.Code == "OK" {
			okCount++
		} else {
			failCount++
		}
	}

	newSnap := &controlSnapshot{
		have:        true,
		lastRev:     req.Rev,
		lastReqID:   reqID,
		lastBody:    append([]byte(nil), rawBody...),
		lastResults: cloneResults(results),
		entries:     newEntries,
		order:       order,
		updatedAt:   a.now(),
	}
	a.snaps[c.ControlID()] = newSnap

	// 4. RULE_RESULT must be enqueued before starting new listeners so that any
	// OPEN for the new snapshot is ordered after it in the control write queue.
	if !c.EnqueueRuleResult(reqID, req.Rev, results) {
		a.routerMu.Unlock()
		a.log.Warn("rule_sync_result_enqueue_failed", "event", "rule_sync_result_enqueue_failed",
			"deviceId", c.DeviceID(), "controlId", c.ControlID(), "rev", req.Rev, "code", "QUEUE_FULL")
		return
	}
	for _, id := range order {
		e := newEntries[id]
		if e == nil {
			continue
		}
		if _, isChanged := changed[id]; !isChanged {
			continue
		}
		if e.desc.IsDomain() {
			// Open the route only after RULE_RESULT has been enqueued so the
			// device always receives the result before a matching OPEN.
			if e.rt != nil && e.result.Code == "OK" && e.result.PublicHost != nil && e.host != "" {
				a.addDomainRoute(e.host, &domainRoute{
					Host: e.host, ControlID: c.ControlID(), DeviceID: c.DeviceID(),
					InternalID: c.InternalID(), RuleID: e.desc.ID, Gen: e.desc.Gen,
					Instance: e.rt.Instance(), ServiceType: e.desc.ServiceType,
					Label: e.label, TLSName: e.desc.TLSName, Control: c, Rule: e.rt,
					Paused: a.domainPausedCached(c.InternalID(), e.desc.ID),
				})
			}
			continue
		}
		if e.lst != nil {
			e.lst.Start()
		}
	}
	a.routerMu.Unlock()

	a.log.Info("rule_sync", "event", "rule_sync",
		"deviceId", c.DeviceID(), "controlId", c.ControlID(), "rev", req.Rev,
		"rules", len(req.Rules), "ok", okCount, "rejected", failCount,
		"durationMs", a.now().Sub(start).Milliseconds())
}

// evaluateRuleLocked evaluates policy for a new/changed rule and binds its
// listener (not yet started). Caller holds routerMu.
func (a *App) evaluateDomainRuleLocked(c *device.Control, r protocol.Rule, limits protocol.Limits, start time.Time) (protocol.RuleResultItem, *session.Rule, *listener.Listener) {
	res := protocol.RuleResultItem{ID: r.ID, Gen: r.Gen, Domain: true}
	fail := func(code, reason string) (protocol.RuleResultItem, *session.Rule, *listener.Listener) {
		res.Code = code
		res.PublicHost = nil
		a.log.Warn("rule_bind", "event", "rule_bind",
			"deviceId", c.DeviceID(), "controlId", c.ControlID(), "ruleId", r.ID, "gen", r.Gen,
			"mode", "domain", "serviceType", r.ServiceType, "code", code, "reason", reason,
			"durationMs", a.now().Sub(start).Milliseconds())
		return res, nil, nil
	}
	normalized, err := policy.NormalizeDomainInput(r.Subdomain)
	if err != nil {
		return fail("DOMAIN_INVALID", "invalid_subdomain")
	}
	if r.MaxSessions > limits.MaxSessions {
		return fail("QUOTA_EXCEEDED", "max_sessions_exceeds_limit")
	}
	if eng := a.engine.Load(); eng != nil {
		dec := eng.AuthorizeDomainRule(c.DeviceID(), r.ID, a.now())
		if !dec.Allowed {
			code := dec.Code
			if code == "" {
				code = "DOMAIN_ALLOC_FAILED"
			}
			return fail(code, dec.Reason)
		}
	}
	registry := a.domainRegistry()
	internalID := c.InternalID()
	if internalID == "" {
		if cfg := a.cfg.Load(); cfg != nil {
			if cd, ok := cfg.Device(c.DeviceID()); ok {
				internalID = cd.InternalID
			}
		}
	}
	oldLabel := ""
	if cur, ok, _ := registry.CurrentDomain(internalID, r.ID); ok {
		oldLabel = cur.Label
	}
	label, err := registry.ClaimDomain(internalID, r.ID, normalized, a.now())
	if err != nil {
		switch {
		case errors.Is(err, policy.ErrDomainInvalid):
			return fail("DOMAIN_INVALID", "invalid_subdomain")
		case errors.Is(err, policy.ErrDomainInUse):
			return fail("DOMAIN_IN_USE", "domain_in_use")
		default:
			return fail("DOMAIN_ALLOC_FAILED", "domain_alloc_failed")
		}
	}
	suffix := strings.ToLower(strings.TrimSpace(registry.DomainSuffix()))
	suffix = strings.TrimPrefix(suffix, ".")
	if suffix == "" {
		suffix = policy.DefaultDomainSuffix
	}
	// Cache the persisted pause marker alongside the route so data-plane
	// admission never queries SQLite.
	paused := registry.DomainPaused(internalID, r.ID)
	a.setDomainPausedCache(internalID, r.ID, paused)
	if oldLabel != "" && oldLabel != label {
		a.setDomainOwnerHistorical(oldLabel)
	}
	a.setDomainOwner(label, internalID, r.ID)
	fullHost := label + "." + suffix
	sessions, bandwidth := ruleCaps(a.engine.Load(), c.DeviceID(), r)
	rt := a.sessions.RegisterRule(session.RuleParams{
		Control:        c,
		DeviceID:       c.DeviceID(),
		RuleID:         r.ID,
		Gen:            r.Gen,
		RemotePort:     0,
		MaxSessions:    sessions,
		IdleTimeoutSec: r.IdleTimeoutSec,
		BandwidthKbps:  bandwidth,
		Domain:         true,
		ServiceType:    r.ServiceType,
		Label:          label,
		FullHost:       fullHost,
		TLSName:        r.TLSName,
	})
	hostCopy := fullHost
	res.Code = "OK"
	res.PublicHost = &hostCopy
	a.log.Info("rule_bind", "event", "rule_bind",
		"deviceId", c.DeviceID(), "controlId", c.ControlID(), "ruleId", r.ID, "gen", r.Gen,
		"mode", "domain", "serviceType", r.ServiceType, "publicHost", fullHost,
		"code", "OK", "durationMs", a.now().Sub(start).Milliseconds())
	return res, rt, nil
}

func (a *App) evaluateRuleLocked(c *device.Control, r protocol.Rule, limits protocol.Limits, start time.Time) (protocol.RuleResultItem, *session.Rule, *listener.Listener) {
	if r.IsDomain() {
		return a.evaluateDomainRuleLocked(c, r, limits, start)
	}
	res := protocol.RuleResultItem{ID: r.ID, Gen: r.Gen}
	fail := func(code string) (protocol.RuleResultItem, *session.Rule, *listener.Listener) {
		res.Code = code
		res.BoundPort = nil
		a.log.Warn("rule_bind", "event", "rule_bind",
			"deviceId", c.DeviceID(), "controlId", c.ControlID(), "ruleId", r.ID, "gen", r.Gen,
			"code", code, "durationMs", a.now().Sub(start).Milliseconds())
		return res, nil, nil
	}

	// PORT_DENIED: must be within the device's authorized portRanges and not a
	// reserved port / the access listen port.
	allowedPort := false
	for _, pr := range limits.PortRanges {
		if r.RemotePort >= pr[0] && r.RemotePort <= pr[1] {
			allowedPort = true
			break
		}
	}
	if !allowedPort {
		return fail("PORT_DENIED")
	}
	if cfg := a.cfg.Load(); cfg != nil && cfg.ReservesPort(r.RemotePort) {
		return fail("PORT_DENIED")
	}

	// Managed policy: node-side entry authorization is checked before binding.
	// Missing/mismatched reservations are reported with the existing
	// PORT_DENIED protocol code and a detailed console reason.
	if eng := a.engine.Load(); eng != nil {
		dec := eng.AuthorizeRule(c.DeviceID(), r.ID, r.RemotePort, a.now())
		if !dec.Allowed {
			a.log.Warn("rule_bind", "event", "rule_bind",
				"deviceId", c.DeviceID(), "controlId", c.ControlID(), "ruleId", r.ID, "gen", r.Gen,
				"code", dec.Code, "reason", dec.Reason, "durationMs", a.now().Sub(start).Milliseconds())
			res.Code = dec.Code
			res.BoundPort = nil
			return res, nil, nil
		}
	}

	// ACL_DENIED: allowedSources must be non-empty and each CIDR contained in
	// one of the device's authorized sourceCidrs.
	if len(r.AllowedSources) == 0 {
		return fail("ACL_DENIED")
	}
	parsed := make([]netip.Prefix, 0, len(r.AllowedSources))
	for _, s := range r.AllowedSources {
		p, ok := protocol.ParseIPv4Prefix(s)
		if !ok {
			return fail("ACL_DENIED")
		}
		covered := false
		for _, dc := range limits.SourceCidrs {
			dp, ok := protocol.ParseIPv4Prefix(dc)
			if ok && dp.Bits() <= p.Bits() && dp.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return fail("ACL_DENIED")
		}
		parsed = append(parsed, p)
	}

	// QUOTA_EXCEEDED: per-rule maxSessions above the negotiated limit.
	if r.MaxSessions > limits.MaxSessions {
		return fail("QUOTA_EXCEEDED")
	}

	sessions, bandwidth := ruleCaps(a.engine.Load(), c.DeviceID(), r)
	rt := a.sessions.RegisterRule(session.RuleParams{
		Control:        c,
		DeviceID:       c.DeviceID(),
		RuleID:         r.ID,
		Gen:            r.Gen,
		RemotePort:     r.RemotePort,
		AllowedSources: parsed,
		MaxSessions:    sessions,
		IdleTimeoutSec: r.IdleTimeoutSec,
		BandwidthKbps:  bandwidth,
	})

	cfg := a.cfg.Load()
	if cfg == nil {
		a.sessions.RemoveRule(rt, "LISTENER_FAILED")
		return fail("LISTENER_FAILED")
	}
	lst, err := a.listeners.Bind(cfg.PublicBindAddr, r.RemotePort, listener.Route{
		ControlID: c.ControlID(),
		DeviceID:  c.DeviceID(),
		RuleID:    r.ID,
		Gen:       r.Gen,
		Handle:    rt,
	})
	if err != nil {
		a.sessions.RemoveRule(rt, "LISTENER_FAILED")
		code := "LISTENER_FAILED"
		var le *listener.Error
		if errors.As(err, &le) && le.Code == listener.CodePortInUse {
			code = "PORT_IN_USE"
		}
		return fail(code)
	}
	port := r.RemotePort
	res.Code = "OK"
	res.BoundPort = &port
	a.log.Info("rule_bind", "event", "rule_bind",
		"deviceId", c.DeviceID(), "controlId", c.ControlID(), "ruleId", r.ID, "gen", r.Gen,
		"code", "OK", "boundPort", port, "durationMs", a.now().Sub(start).Milliseconds())
	return res, rt, lst
}

// onAccept is invoked by the listener accept loop with a freshly accepted
// business connection. It pins the route instance and hands it to sessions.
func (a *App) onAccept(route listener.Route, conn *net.TCPConn, remote netip.AddrPort) {
	if a.shuttingDown.Load() || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	rule, ok := route.Handle.(*session.Rule)
	if !ok || rule == nil || !rule.Alive() ||
		rule.Instance() != route.Instance || rule.Gen() != route.Gen ||
		rule.RuleID() != route.RuleID || rule.Control().ControlID() != route.ControlID {
		_ = conn.Close()
		return
	}
	a.sessions.HandleAccept(rule, conn, remote, a.now())
}

// onListenerFailure freezes a rule whose listener exited unexpectedly and
// emits RULE_DOWN. Failures from old/closed listeners are ignored.
func (a *App) onListenerFailure(route listener.Route, code string) {
	a.routerMu.Lock()
	snap := a.snaps[route.ControlID]
	var entry *ruleEntry
	if snap != nil {
		entry = snap.entries[route.RuleID]
	}
	if entry == nil || entry.lst == nil || entry.lst.Instance() != route.Instance ||
		entry.desc.Gen != route.Gen || entry.control == nil || !entry.control.Active() {
		a.routerMu.Unlock()
		return
	}
	c := entry.control
	lst := entry.lst
	rt := entry.rt
	entry.lst = nil
	entry.rt = nil
	entry.result = protocol.RuleResultItem{ID: entry.desc.ID, Gen: entry.desc.Gen, Code: "LISTENER_FAILED", BoundPort: nil}
	if snap.have {
		for i := range snap.lastResults {
			if snap.lastResults[i].ID == route.RuleID && snap.lastResults[i].Gen == route.Gen {
				snap.lastResults[i] = cloneResult(entry.result)
			}
		}
	}
	a.routerMu.Unlock()

	if lst != nil {
		_ = lst.Close() // already failed; releases port-table entry/slot
	}
	if rt != nil {
		a.sessions.RemoveRule(rt, "LISTENER_FAILED")
	}
	c.EnqueueRuleDown(route.RuleID, route.Gen, "LISTENER_FAILED")
	a.log.Warn("rule_down", "event", "rule_down",
		"deviceId", route.DeviceID, "controlId", route.ControlID,
		"ruleId", route.RuleID, "gen", route.Gen, "code", "LISTENER_FAILED")
}

// handleControlClosed revokes all rules, listeners and sessions of a control
// generation. Cleanup is matched by control generation and listener instance.
func (a *App) handleControlClosed(c *device.Control) {
	cid := c.ControlID()
	a.removeRoutesByControl(cid)
	a.routerMu.Lock()
	snap := a.snaps[cid]
	delete(a.snaps, cid)
	var lsts []*listener.Listener
	if snap != nil {
		for _, e := range snap.entries {
			if e.lst != nil {
				lsts = append(lsts, e.lst)
			}
		}
	}
	a.routerMu.Unlock()

	for _, l := range lsts {
		_ = l.Close()
	}
	a.sessions.RemoveByControl(cid, "STALE_RULE")
	a.log.Info("control_cleanup", "event", "control_cleanup",
		"deviceId", c.DeviceID(), "controlId", cid, "code", "CONTROL_CLOSED")
}

// enforcePolicy applies entry authorization from a newly installed policy
// engine to already registered rules. Rules that are no longer authorized lose
// their listener and sessions without mutating device-reported rev/gen.
func (a *App) enforcePolicy(e *policy.Engine) {
	if e == nil {
		return
	}
	type revoke struct {
		lst       *listener.Listener
		rt        *session.Rule
		host      string
		controlID string
		ruleID    string
		gen       uint32
		instance  uint64
		downCode  string
		control   *device.Control
	}
	var revokes []revoke
	a.routerMu.Lock()
	now := a.now()
	for _, snap := range a.snaps {
		if snap == nil {
			continue
		}
		for id, entry := range snap.entries {
			if entry == nil || entry.control == nil || !entry.control.Active() {
				continue
			}
			var dec policy.RuleDecision
			if entry.desc.IsDomain() {
				dec = e.AuthorizeDomainRule(entry.deviceID, id, now)
			} else {
				dec = e.AuthorizeRule(entry.deviceID, id, entry.desc.RemotePort, now)
			}
			if dec.Allowed {
				if entry.rt != nil {
					entry.rt.SetCaps(ruleCaps(e, entry.deviceID, entry.desc))
				}
				continue
			}
			downCode := ""
			if entry.desc.IsDomain() {
				downCode = dec.Code
				if downCode == "" || downCode == "PORT_DENIED" {
					downCode = "DOMAIN_ALLOC_FAILED"
				}
			}
			if entry.lst != nil || entry.rt != nil {
				rv := revoke{lst: entry.lst, rt: entry.rt, host: entry.host, controlID: entry.control.ControlID(), ruleID: entry.desc.ID, gen: entry.desc.Gen,
					downCode: downCode, control: entry.control}
				if entry.rt != nil {
					rv.instance = entry.rt.Instance()
				}
				revokes = append(revokes, rv)
			}
			entry.lst = nil
			entry.rt = nil
			if entry.desc.IsDomain() {
				entry.result = protocol.RuleResultItem{ID: entry.desc.ID, Gen: entry.desc.Gen, Code: downCode, Domain: true}
			} else {
				entry.result = protocol.RuleResultItem{ID: entry.desc.ID, Gen: entry.desc.Gen, Code: dec.Code, BoundPort: nil}
			}
			if snap.have {
				for i := range snap.lastResults {
					if snap.lastResults[i].ID == entry.desc.ID && snap.lastResults[i].Gen == entry.desc.Gen {
						snap.lastResults[i] = cloneResult(entry.result)
					}
				}
			}
			a.log.Warn("rule_policy_revoked", "event", "rule_policy_revoked",
				"deviceId", entry.deviceID, "ruleId", entry.desc.ID, "gen", entry.desc.Gen,
				"code", dec.Code, "reason", dec.Reason)
		}
	}
	a.routerMu.Unlock()
	for _, r := range revokes {
		if r.control != nil && r.downCode != "" {
			r.control.EnqueueRuleDown(r.ruleID, r.gen, r.downCode)
		}
		if r.host != "" {
			a.removeDomainRoute(r.host, r.controlID, r.ruleID, r.gen, r.instance)
		}
		if r.lst != nil {
			_ = r.lst.Close()
		}
		if r.rt != nil {
			a.sessions.RemoveRule(r.rt, "POLICY_REVOKED")
		}
	}
}

// Hooks implementation for device.Manager.

func (a *App) HandleRuleSync(c *device.Control, req *protocol.RuleSync, rawBody []byte, reqID uint32) {
	a.handleRuleSync(c, req, rawBody, reqID)
}

func (a *App) HandleBind(b *protocol.Bind, conn *tls.Conn) {
	a.sessions.HandleBind(b, conn)
}

func (a *App) HandleOpenError(c *device.Control, sessionID, code string) {
	a.sessions.HandleOpenError(c.ControlID(), sessionID, code)
}

func (a *App) HandleCancel(c *device.Control, sessionID, code string) {
	a.sessions.HandleCancelFromDevice(c.ControlID(), sessionID, code)
}

func (a *App) HandleControlClosed(c *device.Control) {
	a.handleControlClosed(c)
}

func (a *App) OnControlPaused(c *device.Control) {
	a.sessions.DropQueuesByControl(c.ControlID(), "DEVICE_PAUSED")
}

func (a *App) Stats(c *device.Control) device.StatsSnapshot {
	s := a.sessions.StatsFor(c.ControlID())
	return device.StatsSnapshot{
		Queued:        s.Queued,
		Pending:       s.Pending,
		Active:        s.Active,
		QueueTimeouts: s.Counters.QueueTimeouts,
		QuotaDrops:    s.Counters.QuotaDrops,
		ACLDrops:      s.Counters.ACLDrops,
		PairTimeouts:  s.Counters.PairTimeouts,
	}
}

func (a *App) String() string {
	return fmt.Sprintf("app(%s)", a.CurrentConfig().Listen)
}
func ruleCaps(e *policy.Engine, deviceID string, r protocol.Rule) (int, int) {
	n, b := r.MaxSessions, r.BandwidthKbps
	if e != nil {
		if entry := e.EntryFor(deviceID, r.ID); entry != nil && entry.RemotePort == r.RemotePort {
			if entry.SessionCap > 0 && entry.SessionCap < n {
				n = entry.SessionCap
			}
			if entry.BandwidthCap > 0 && (b == 0 || entry.BandwidthCap < b) {
				b = entry.BandwidthCap
			}
		}
	}
	return n, b
}
