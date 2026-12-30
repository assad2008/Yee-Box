package admin

import (
	"net/http"
	"time"

	"yeebox/server/internal/policy"
)

func (s *Server) handleLimits(w http.ResponseWriter, r *http.Request) {
	ac := authFrom(r)
	if !canRead(ac.Account) {
		s.writeError(w, r, http.StatusForbidden, "FORBIDDEN", "not permitted", "", "")
		return
	}
	p := s.store.Current()
	now := s.now()
	controls := s.buildControlViews()
	live := s.liveLite()
	deviceRows := []map[string]any{}
	for i := range p.Devices {
		d := &p.Devices[i]
		if !inGroupScope(ac.Account, d.GroupID) {
			continue
		}
		ctrl := controls[d.ID]
		active, queued := 0, 0
		for _, ls := range live {
			if ls.DeviceID == d.ID {
				if ls.State == "queued" {
					queued++
				} else {
					active++
				}
			}
		}
		row := map[string]any{
			"deviceId": d.ID, "displayName": d.DisplayName, "groupId": d.GroupID,
			"configured": map[string]any{
				"maxRules": d.MaxRules, "maxSessions": d.MaxSessions, "maxPending": d.MaxPending,
				"maxQueued": d.MaxQueued, "bandwidthKbps": d.BandwidthKbps,
				"portRanges": d.PortRanges, "sourceCidrs": d.SourceCidrs,
			},
			"selfReported": nil, "negotiated": nil,
			"activeSessions": active, "queued": queued,
			"controlState": func() string {
				_, bound := s.deviceBinding(d)
				return deviceControlState(d, ctrl, bound, now)
			}(),
			"note":         "",
		}
		if ctrl != nil {
			row["selfReported"] = ctrl.Capacity
			row["negotiated"] = negotiatedLimitsFor(s, d.ID, ctrl)
			if ctrl.Paused {
				row["note"] = "心跳暂停：停止新派发，既有会话保留"
			}
		} else {
			row["note"] = "设备离线：自报容量与协商值以最后一次认证为准，当前未知"
		}
		deviceRows = append(deviceRows, row)
	}
	out := map[string]any{
		"devices": deviceRows,
		"validation": map[string]any{
			"nodeMaxSessions": "1..1024", "nodeMaxPending": "1..maxSessions",
			"nodeMaxQueued": "0..maxSessions", "queueTimeoutMs": "0..2000",
			"deviceMaxRules": "1..16（域名模式不受授权端口数限制，旧端口模式仍受端口数限制）", "deviceMaxSessions": "1..min(4, 节点上限)",
			"deviceMaxPending": "1..设备 maxSessions", "deviceMaxQueued": "0..设备 maxSessions",
			"ruleIdleTimeoutSec": "30..86400", "bandwidthKbps": "0 或 64..100000（0 表示该层不限）",
		},
		"notes": []string{
			"节点限额变动只限制新接入，不强杀既有活动连接；降低上限后需查看新准入上限与旧连接协商值",
			"设备级端口、来源、并发、排队、带宽变更会撤销该设备控制连接并要求重新认证同步",
			"带宽由设备层与规则层共同扣减，两个方向共享额度",
		},
		"restricted": !isSystemAdmin(ac.Account),
	}
	if isSystemAdmin(ac.Account) {
		out["node"] = map[string]any{
			"maxSessions": p.Node.MaxSessions, "maxPending": p.Node.MaxPending,
			"maxQueued": p.Node.MaxQueued, "queueTimeoutMs": p.Node.QueueTimeoutMs,
			"hostCaps": func() map[string]any {
				h := s.store.Host()
				if h == nil {
					return nil
				}
				return map[string]any{"maxSessions": h.MaxSessions, "maxPending": h.MaxPending, "maxQueued": h.MaxQueued, "queueTimeoutMs": h.QueueTimeoutMs}
			}(),
			"reservedPorts": p.Node.ReservedPorts,
		}
		qn, pn, an := s.appTotals()
		out["usage"] = map[string]any{"queued": qn, "pending": pn, "active": an}
	}
	_ = policy.FormatTime(time.Time{})
	s.writeJSON(w, r, http.StatusOK, out)
}
