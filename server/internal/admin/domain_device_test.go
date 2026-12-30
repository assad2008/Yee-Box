package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/auth"
)

func TestDomainDeviceCreateIssuesOneTimeToken(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	status, pv := env.preview(map[string]any{
		"type":   "device.create",
		"reason": "添加办公室设备",
		"device": map[string]any{"displayName": "办公室设备"},
	})
	if status != http.StatusOK {
		t.Fatalf("preview status=%d body=%v", status, pv)
	}
	if pv["tokenIssuance"] != true {
		t.Fatalf("preview should declare tokenIssuance: %v", pv)
	}
	rawPV, _ := json.Marshal(pv)
	if strings.Contains(string(rawPV), "deviceToken") {
		t.Fatalf("preview leaked token field: %s", rawPV)
	}
	pid, _ := pv["previewId"].(string)
	idem := "idem-create-domain-1"
	status, applied := env.apply(pid, "", idem)
	if status != http.StatusAccepted {
		t.Fatalf("apply status=%d body=%v", status, applied)
	}
	secrets, _ := applied["secrets"].(map[string]any)
	token, _ := secrets["deviceToken"].(string)
	if len(token) != 43 {
		t.Fatalf("expected 43-char token, got %v", applied["secrets"])
	}
	managedID, _ := secrets["deviceId"].(string)
	if managedID == "" {
		t.Fatal("missing managed device id in secrets")
	}
	// Idempotent replay must not include plaintext token.
	replayBody := map[string]any{"previewId": pid}
	status, replay := env.do(http.MethodPost, "/api/v1/changes/apply", replayBody, map[string]string{
		"If-Match": env.etag(), "Idempotency-Key": idem,
	})
	if status != http.StatusAccepted {
		t.Fatalf("replay status=%d body=%v", status, replay)
	}
	if _, has := replay["secrets"]; has {
		t.Fatalf("replay leaked secrets: %v", replay)
	}
	// Stored policy has hash + domain mode, never plaintext.
	p := env.store.Current()
	var dev *struct{}
	_ = dev
	var found bool
	for i := range p.Devices {
		if p.Devices[i].ID == managedID {
			found = true
			if p.Devices[i].Mode != "domain" || !p.Devices[i].Enabled {
				t.Fatalf("device not domain/enabled: %+v", p.Devices[i])
			}
			if len(p.Devices[i].TokenSlots) != 1 || p.Devices[i].TokenSlots[0].Hash != auth.HashToken(token) {
				t.Fatalf("token hash mismatch: %+v", p.Devices[i].TokenSlots)
			}
			if p.Devices[i].Owner != "" {
				t.Fatalf("new device owner should be empty: %q", p.Devices[i].Owner)
			}
		}
	}
	if !found {
		t.Fatal("created device not found in policy")
	}

	// Device list: actual device id blank (pending binding), no owner key.
	status, list := env.do(http.MethodGet, "/api/v1/devices", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("devices status=%d body=%v", status, list)
	}
	items, _ := list["items"].([]any)
	seen := false
	for _, it := range items {
		row, _ := it.(map[string]any)
		if row["id"] == managedID {
			seen = true
			if row["deviceId"] != "" || row["controlState"] != "pending_binding" || row["mode"] != "domain" {
				t.Fatalf("unexpected device row: %v", row)
			}
			if _, has := row["owner"]; has {
				t.Fatalf("device view still exposes owner: %v", row)
			}
		}
	}
	if !seen {
		t.Fatal("created device missing from list")
	}

	// Overview must not count an unbound domain device as offline.
	status, ov := env.do(http.MethodGet, "/api/v1/overview", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("overview status=%d body=%v", status, ov)
	}
	offline, _ := ov["offlineDevices"].([]any)
	for _, it := range offline {
		row, _ := it.(map[string]any)
		if row["id"] == managedID {
			t.Fatalf("pending_binding device counted as offline in overview: %v", row)
		}
	}

	// Reissue token revokes old hash and returns a new plaintext once.
	status, pv2 := env.preview(map[string]any{
		"type": "device.credentials.issue", "deviceId": managedID, "reason": "重新签发令牌",
	})
	if status != http.StatusOK {
		t.Fatalf("reissue preview status=%d body=%v", status, pv2)
	}
	pid2, _ := pv2["previewId"].(string)
	status, applied2 := env.apply(pid2, "", "idem-reissue-domain-1")
	if status != http.StatusAccepted {
		t.Fatalf("reissue apply status=%d body=%v", status, applied2)
	}
	sec2, _ := applied2["secrets"].(map[string]any)
	token2, _ := sec2["deviceToken"].(string)
	if len(token2) != 43 || token2 == token {
		t.Fatalf("expected fresh token, got %v", applied2["secrets"])
	}
	if !env.store.IsHashRevoked(auth.HashToken(token)) {
		t.Fatal("old token hash was not revoked")
	}
	p2 := env.store.Current()
	for i := range p2.Devices {
		if p2.Devices[i].ID == managedID {
			if len(p2.Devices[i].TokenSlots) != 1 || p2.Devices[i].TokenSlots[0].Hash != auth.HashToken(token2) {
				t.Fatalf("reissued token slot mismatch: %+v", p2.Devices[i].TokenSlots)
			}
		}
	}
}

func TestDomainBindingPauseAndUnbind(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	status, pv := env.preview(map[string]any{
		"type":   "device.create",
		"reason": "添加待绑定设备",
		"device": map[string]any{"displayName": "NAS 设备"},
	})
	if status != http.StatusOK {
		t.Fatalf("create preview: %d %v", status, pv)
	}
	pid, _ := pv["previewId"].(string)
	status, applied := env.apply(pid, "", "idem-domain-create-2")
	if status != http.StatusAccepted {
		t.Fatalf("create apply: %d %v", status, applied)
	}
	sec, _ := applied["secrets"].(map[string]any)
	managedID, _ := sec["deviceId"].(string)
	token1, _ := sec["deviceToken"].(string)
	if managedID == "" || token1 == "" {
		t.Fatalf("missing create secrets: %v", applied)
	}
	var internalID string
	for i := range env.store.Current().Devices {
		d := &env.store.Current().Devices[i]
		if d.ID == managedID {
			internalID = d.InternalID
		}
	}
	if internalID == "" {
		t.Fatal("created device internal id missing")
	}
	reportedID := "a2b3c4d5e6f7g2h3"
	if err := env.store.BindDevice(internalID, reportedID, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Bound but offline: list shows the reported id and offline state, not pending.
	status, list := env.do(http.MethodGet, "/api/v1/devices", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("devices: %d %v", status, list)
	}
	foundRow := false
	for _, it := range list["items"].([]any) {
		row, _ := it.(map[string]any)
		if row["id"] != managedID {
			continue
		}
		foundRow = true
		if row["deviceId"] != reportedID || row["controlState"] != "offline" || row["boundAt"] == "" {
			t.Fatalf("bound device view: %v", row)
		}
	}
	if !foundRow {
		t.Fatal("created device not in list")
	}

	// Domain rule pause/resume changes.
	if _, err := env.store.ClaimDomain(internalID, "r1", "nas", time.Now()); err != nil {
		t.Fatal(err)
	}
	status, pausePV := env.preview(map[string]any{
		"type": "domain.pause", "deviceId": managedID, "ruleId": "r1", "reason": "暂停规则",
	})
	if status != http.StatusOK || pausePV["rulePaused"] != true {
		t.Fatalf("pause preview: %d %v", status, pausePV)
	}
	status, applied = env.apply(pausePV["previewId"].(string), "", "idem-pause-1")
	if status != http.StatusAccepted {
		t.Fatalf("pause apply: %d %v", status, applied)
	}
	if !env.store.DomainPaused(internalID, "r1") {
		t.Fatal("pause flag not persisted")
	}
	status, resumePV := env.preview(map[string]any{
		"type": "domain.resume", "deviceId": managedID, "ruleId": "r1", "reason": "恢复规则",
	})
	if status != http.StatusOK || resumePV["rulePaused"] != false {
		t.Fatalf("resume preview: %d %v", status, resumePV)
	}
	status, applied = env.apply(resumePV["previewId"].(string), "", "idem-resume-1")
	if status != http.StatusAccepted {
		t.Fatalf("resume apply: %d %v", status, applied)
	}
	if env.store.DomainPaused(internalID, "r1") {
		t.Fatal("pause flag not cleared")
	}

	// Token rotation preserves the hardware binding and domain ownership.
	status, issuePV := env.preview(map[string]any{
		"type": "device.credentials.issue", "deviceId": managedID, "reason": "轮换令牌",
	})
	if status != http.StatusOK || issuePV["tokenIssuance"] != true {
		t.Fatalf("issue preview: %d %v", status, issuePV)
	}
	status, applied = env.apply(issuePV["previewId"].(string), "", "idem-issue-2")
	if status != http.StatusAccepted {
		t.Fatalf("issue apply: %d %v", status, applied)
	}
	sec, _ = applied["secrets"].(map[string]any)
	token2, _ := sec["deviceToken"].(string)
	if len(token2) != 43 || token2 == token1 {
		t.Fatalf("bad rotated token: %v", applied["secrets"])
	}
	if _, ok, _ := env.store.BindingByInternal(internalID); !ok {
		t.Fatal("token rotation cleared binding")
	}
	if _, ok, _ := env.store.CurrentDomain(internalID, "r1"); !ok {
		t.Fatal("token rotation cleared domain ownership")
	}
	if !env.store.IsHashRevoked(auth.HashToken(token1)) {
		t.Fatal("old token not revoked after rotation")
	}

	// Explicit hardware unbind revokes the old token, reissues a new one, clears
	// the hardware binding and returns the device to pending binding.
	status, unbindPV := env.preview(map[string]any{
		"type": "device.unbind", "deviceId": managedID, "reason": "更换硬件",
	})
	if status != http.StatusOK || unbindPV["tokenIssuance"] != true {
		t.Fatalf("unbind preview: %d %v", status, unbindPV)
	}
	status, applied = env.apply(unbindPV["previewId"].(string), "", "idem-unbind-1")
	if status != http.StatusAccepted {
		t.Fatalf("unbind apply: %d %v", status, applied)
	}
	sec, _ = applied["secrets"].(map[string]any)
	token3, _ := sec["deviceToken"].(string)
	if len(token3) != 43 || token3 == token2 {
		t.Fatalf("bad unbind token: %v", applied["secrets"])
	}
	if _, ok, _ := env.store.BindingByInternal(internalID); ok {
		t.Fatal("unbind kept hardware binding")
	}
	if !env.store.IsHashRevoked(auth.HashToken(token2)) {
		t.Fatal("unbind did not revoke old token")
	}
	if _, ok, _ := env.store.CurrentDomain(internalID, "r1"); !ok {
		t.Fatal("unbind removed domain ownership")
	}
	status, detail := env.do(http.MethodGet, "/api/v1/devices/"+managedID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("detail: %d %v", status, detail)
	}
	if detail["controlState"] != "pending_binding" || detail["deviceId"] != "" || detail["lastReportedAt"] != "" {
		t.Fatalf("unbound device detail: %v", detail)
	}
}

func TestLegacyDeviceConvertToDomainMode(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	oldHash := strings.Repeat("a", 64)
	status, pv := env.preview(map[string]any{
		"type": "device.update", "deviceId": "box-01", "reason": "切换为域名模式",
		"device": map[string]any{
			"id": "box-01", "displayName": "box-01", "groupId": "", "owner": "legacy",
			"tags": []any{}, "purpose": "转换测试", "enabled": true, "registeredOnly": true,
			"portRanges": [][]int{{20000, 20029}}, "sourceCidrs": []string{"127.0.0.0/8"},
			"maxRules": 4, "maxSessions": 4, "maxPending": 2, "maxQueued": 2, "bandwidthKbps": 0,
			"mode": "domain",
		},
	})
	if status != http.StatusOK || pv["tokenIssuance"] != true {
		t.Fatalf("convert preview: %d %v", status, pv)
	}
	status, applied := env.apply(pv["previewId"].(string), "", "idem-convert-1")
	if status != http.StatusAccepted {
		t.Fatalf("convert apply: %d %v", status, applied)
	}
	sec, _ := applied["secrets"].(map[string]any)
	token, _ := sec["deviceToken"].(string)
	if len(token) != 43 {
		t.Fatalf("conversion did not issue token: %v", applied["secrets"])
	}
	d := env.store.Current().DeviceByID("box-01")
	if d == nil || d.Mode != "domain" || d.RegisteredOnly || len(d.PortRanges) != 0 || len(d.SourceCidrs) != 0 {
		t.Fatalf("converted device state: %+v", d)
	}
	if d.Owner != "" {
		t.Fatalf("conversion kept legacy owner: %q", d.Owner)
	}
	if len(d.TokenSlots) != 1 || d.TokenSlots[0].Hash != auth.HashToken(token) {
		t.Fatalf("converted token slots: %+v", d.TokenSlots)
	}
	if !env.store.IsHashRevoked(oldHash) {
		t.Fatal("conversion did not revoke old token")
	}
}

func TestDomainTokenIssuedOnlyOnApproval(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	env.reauth(testPassword)
	cur := env.store.Current()
	node := cur.Node
	node.TwoPersonApproval = true
	if status, body := env.previewApply(map[string]any{
		"type": "node.update", "reason": "启用双人审批", "node": toMap(t, node),
	}, cur.Node.DisplayName); status != http.StatusAccepted {
		t.Fatalf("enable approval: %d %v", status, body)
	}
	status, pv := env.preview(map[string]any{
		"type": "device.create", "reason": "审批创建设备",
		"device": map[string]any{"displayName": "审批设备"},
	})
	if status != http.StatusOK || pv["requiresApproval"] != true || pv["tokenIssuance"] != true {
		t.Fatalf("create preview: %d %v", status, pv)
	}
	status, submitted := env.apply(pv["previewId"].(string), "", "idem-domain-approval-1")
	if status != http.StatusAccepted || submitted["status"] != "pending_approval" {
		t.Fatalf("submit: %d %v", status, submitted)
	}
	if _, has := submitted["secrets"]; has {
		t.Fatalf("pending approval leaked secrets: %v", submitted)
	}
	changeID, _ := submitted["changeId"].(string)
	if _, err := env.accounts.Create(Account{Username: "admin2", DisplayName: "管理员二", Role: RoleSystemAdmin}, "Admin2Passw0rd!x"); err != nil {
		t.Fatal(err)
	}
	client2 := env.newHTTPClient(nil, nil)
	if status, body := env.login("admin2", "Admin2Passw0rd!x", client2); status != http.StatusOK {
		t.Fatalf("admin2 login: %d %v", status, body)
	}
	env.reauth("Admin2Passw0rd!x")
	status, approved := env.do(http.MethodPost, "/api/v1/changes/"+changeID+"/approve", map[string]any{}, nil)
	if status != http.StatusAccepted {
		t.Fatalf("approve: %d %v", status, approved)
	}
	sec, _ := approved["secrets"].(map[string]any)
	token, _ := sec["deviceToken"].(string)
	if len(token) != 43 {
		t.Fatalf("token not issued on approval: %v", approved["secrets"])
	}
	managedID, _ := sec["deviceId"].(string)
	if d := env.store.Current().DeviceByID(managedID); d == nil || len(d.TokenSlots) != 1 || d.TokenSlots[0].Hash != auth.HashToken(token) {
		t.Fatalf("approved device/token not persisted: %+v", d)
	}
}
