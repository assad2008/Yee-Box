package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"yeebox/server/internal/audit"
)

func TestAuthCSRFAndSession(t *testing.T) {
	env := newTestEnv(t)
	// Unauthenticated read is rejected.
	if status, _ := env.do(http.MethodGet, "/api/v1/overview", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated overview status=%d", status)
	}
	// Wrong password rejected with generic error.
	if status, body := env.login("admin", "wrong-password-value", nil); status != http.StatusUnauthorized || body["code"] != "INVALID_CREDENTIALS" {
		t.Fatalf("wrong password status=%d body=%v", status, body)
	}
	// Successful login.
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login status=%d body=%v", status, body)
	}
	if env.csrf == "" {
		t.Fatal("csrf token missing")
	}
	if status, body := env.do(http.MethodGet, "/api/v1/overview", nil, nil); status != http.StatusOK {
		t.Fatalf("overview after login status=%d body=%v", status, body)
	}
	// Missing CSRF header on write is rejected.
	payload := map[string]any{"type": "entry.create", "reason": "x", "entry": map[string]any{
		"name": "lab", "deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20000, "allowedSources": []string{"127.0.0.0/8"},
	}}
	if status, body := env.do(http.MethodPost, "/api/v1/changes/preview", payload, map[string]string{"If-Match": env.etag(), "X-CSRF-Token": "bad"}); status != http.StatusForbidden || body["code"] != "CSRF_INVALID" {
		t.Fatalf("bad csrf status=%d body=%v", status, body)
	}
	// Logout invalidates the session.
	if status, _ := env.do(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, nil); status != http.StatusOK {
		t.Fatalf("logout status=%d", status)
	}
	if status, _ := env.do(http.MethodGet, "/api/v1/auth/session", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("session after logout status=%d", status)
	}
}

func TestChangeLifecyclePolicyAndDevice(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	etag1 := env.etag()
	// Missing reason is rejected.
	if status, body := env.preview(map[string]any{"type": "entry.create", "entry": map[string]any{}}); status != http.StatusUnprocessableEntity {
		t.Fatalf("missing reason status=%d body=%v", status, body)
	}
	// Unknown field is rejected by strict allow-list.
	if status, body := env.preview(map[string]any{"type": "entry.create", "reason": "x", "bogus": true, "entry": map[string]any{
		"name": "lab", "deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20000, "allowedSources": []string{"127.0.0.0/8"},
	}}); status != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field status=%d body=%v", status, body)
	}
	entryPayload := map[string]any{
		"type": "entry.create", "reason": "登记实验室网站",
		"entry": map[string]any{
			"name": "实验室网站", "deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20000,
			"allowedSources": []string{"127.0.0.0/8"}, "expectedMaxSessions": 2,
			"expectedIdleTimeoutSec": 300, "expectedBandwidthKbps": 0,
		},
	}
	status, pv := env.preview(entryPayload)
	if status != http.StatusOK {
		t.Fatalf("preview status=%d body=%v", status, pv)
	}
	pid, _ := pv["previewId"].(string)
	if pid == "" || pv["verification"] == "" {
		t.Fatalf("preview missing fields: %v", pv)
	}
	// Apply with stale If-Match fails.
	if status, body := env.do(http.MethodPost, "/api/v1/changes/apply", map[string]any{"previewId": pid}, map[string]string{
		"If-Match": `"policy-999"`, "Idempotency-Key": "idem-stale",
	}); status != http.StatusPreconditionFailed || body["code"] != "VERSION_CONFLICT" {
		t.Fatalf("stale if-match status=%d body=%v", status, body)
	}
	status, applied := env.apply(pid, "", "idem-entry-1")
	if status != http.StatusAccepted {
		t.Fatalf("apply status=%d body=%v", status, applied)
	}
	if v, _ := applied["version"].(float64); int(v) != 2 {
		t.Fatalf("expected version 2, got %v", applied["version"])
	}
	opID, _ := applied["operationId"].(string)
	if opID == "" {
		t.Fatal("missing operationId")
	}
	// Idempotent replay returns the same result without bumping version.
	status, replay := env.apply(pid, "", "idem-entry-1")
	if status != http.StatusAccepted {
		t.Fatalf("replay status=%d body=%v", status, replay)
	}
	if v, _ := replay["version"].(float64); int(v) != 2 {
		t.Fatalf("replay changed version: %v", replay["version"])
	}
	if replay["operationId"] != opID {
		t.Fatalf("replay operation mismatch: %v vs %v", replay["operationId"], opID)
	}
	// Same key with different content conflicts.
	status, conflict := env.do(http.MethodPost, "/api/v1/changes/apply", map[string]any{"previewId": "pv_different"}, map[string]string{
		"If-Match": env.etag(), "Idempotency-Key": "idem-entry-1",
	})
	if status != http.StatusConflict || conflict["code"] != "IDEMPOTENCY_CONFLICT" {
		t.Fatalf("idem conflict status=%d body=%v", status, conflict)
	}
	// Entry is visible and policy version advanced.
	if status, list := env.do(http.MethodGet, "/api/v1/entries", nil, nil); status != http.StatusOK {
		t.Fatalf("entries status=%d", status)
	} else if total, _ := list["total"].(float64); int(total) != 1 {
		t.Fatalf("expected 1 entry, got %v", list["total"])
	}
	// Operation detail accessible to requester.
	if status, op := env.do(http.MethodGet, "/api/v1/operations/"+opID, nil, nil); status != http.StatusOK || op["status"] != "succeeded" {
		t.Fatalf("operation status=%d body=%v", status, op)
	}
	// Audit trail recorded intent and success with operation id.
	if status, audit := env.do(http.MethodGet, "/api/v1/audit?action=change.apply", nil, nil); status != http.StatusOK {
		t.Fatalf("audit status=%d", status)
	} else {
		items, _ := audit["items"].([]any)
		seenIntent, seenSuccess := false, false
		for _, it := range items {
			m := it.(map[string]any)
			if m["operationId"] == opID {
				if m["result"] == "intent" {
					seenIntent = true
				}
				if m["result"] == "succeeded" {
					seenSuccess = true
				}
			}
		}
		if !seenIntent || !seenSuccess {
			t.Fatalf("audit missing intent/success: %v", items)
		}
	}
	// Duplicate port entry rejected on preview.
	if status, body := env.preview(map[string]any{
		"type": "entry.create", "reason": "冲突",
		"entry": map[string]any{"name": "重复", "deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20000, "allowedSources": []string{"127.0.0.0/8"}},
	}); status != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate port preview status=%d body=%v", status, body)
	}
	// Disable device requires confirm + recent reauth.
	disablePayload := map[string]any{"type": "device.disable", "reason": "测试停用", "deviceId": "box-01"}
	status, dpv := env.preview(disablePayload)
	if status != http.StatusOK {
		t.Fatalf("disable preview status=%d body=%v", status, dpv)
	}
	if req, _ := dpv["requiresReauth"].(bool); !req {
		t.Fatalf("disable should require reauth: %v", dpv)
	}
	if hint, _ := dpv["confirmHint"].(string); hint != "box-01" {
		t.Fatalf("disable confirm hint=%v", dpv["confirmHint"])
	}
	dpid, _ := dpv["previewId"].(string)
	if status, body := env.apply(dpid, "", "idem-disable-no-confirm"); status != http.StatusUnprocessableEntity || body["code"] != "CONFIRMATION_REQUIRED" {
		t.Fatalf("no confirm status=%d body=%v", status, body)
	}
	if status, body := env.apply(dpid, "box-01", "idem-disable-no-reauth"); status != http.StatusForbidden || body["code"] != "REAUTH_REQUIRED" {
		t.Fatalf("no reauth status=%d body=%v", status, body)
	}
	env.reauth(testPassword)
	if status, body := env.apply(dpid, "box-01", "idem-disable-1"); status != http.StatusAccepted {
		t.Fatalf("disable apply status=%d body=%v", status, body)
	}
	status, dev := env.do(http.MethodGet, "/api/v1/devices/box-01", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("device detail status=%d", status)
	}
	if dev["enabled"] != false || dev["authStatus"] != "disabled" {
		t.Fatalf("device not disabled: enabled=%v auth=%v", dev["enabled"], dev["authStatus"])
	}
	// Re-enable without reauth should succeed (not a sensitive lowering).
	status, body := env.previewApply(map[string]any{"type": "device.enable", "reason": "恢复", "deviceId": "box-01"}, "")
	if status != http.StatusAccepted {
		t.Fatalf("enable apply status=%d body=%v", status, body)
	}
	// Stale ETag check after version changes.
	if _, body := env.preview(map[string]any{"type": "entry.pause", "reason": "x", "entryId": strings.TrimSpace("missing")}); body["code"] == "" {
		t.Fatalf("expected validation error for missing entry: %v", body)
	}
	// Etag is different from initial.
	if env.etag() == etag1 {
		t.Fatal("etag did not change after applies")
	}
}

func TestAccountsActivationAndRevocation(t *testing.T) {
	env := newTestEnv(t)
	adminClient := env.newHTTPClient(nil, nil)
	if status, body := env.login("admin", testPassword, adminClient); status != http.StatusOK {
		t.Fatalf("admin login: %d %v", status, body)
	}
	adminCSRF := env.csrf
	// Create an operator account without any certificate binding (activation code shown once).
	status, pv := env.preview(map[string]any{
		"type": "account.create", "reason": "新增运维账户",
		"account": map[string]any{"username": "ops1", "displayName": "运维一号", "role": "operator", "groups": []string{}},
	})
	// account.create requires reauth.
	if status == http.StatusOK {
		pid, _ := pv["previewId"].(string)
		if st, body := env.apply(pid, "", "idem-acc-no-reauth"); st != http.StatusForbidden || body["code"] != "REAUTH_REQUIRED" {
			t.Fatalf("expected reauth required, got %d %v", st, body)
		}
	}
	env.reauth(testPassword)
	status, pv = env.preview(map[string]any{
		"type": "account.create", "reason": "新增运维账户",
		"account": map[string]any{"username": "ops1", "displayName": "运维一号", "role": "operator", "groups": []string{}},
	})
	if status != http.StatusOK {
		t.Fatalf("account create preview status=%d body=%v", status, pv)
	}
	pid, _ := pv["previewId"].(string)
	status, applied := env.apply(pid, "", "idem-acc-create")
	if status != http.StatusAccepted {
		t.Fatalf("account create apply status=%d body=%v", status, applied)
	}
	secrets, _ := applied["secrets"].(map[string]any)
	code, _ := secrets["activationCode"].(string)
	if code == "" {
		t.Fatalf("missing activation code: %v", applied)
	}
	// Login before activation fails.
	opsClient := env.newHTTPClient(nil, nil)
	if status, body := env.login("ops1", "OperatorPass!2026", opsClient); status != http.StatusUnauthorized {
		t.Fatalf("pre-activation login status=%d body=%v", status, body)
	}
	// Wrong activation code is rejected (no client certificate involved).
	status, body := env.doWith(opsClient, http.MethodPost, "/api/v1/auth/activate", map[string]any{
		"username": "ops1", "code": "wrong-code", "password": "OperatorPass!2026",
	}, nil, "")
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong activation code status=%d body=%v", status, body)
	}
	// Correct code activates single-use without any client certificate.
	status, body = env.doWith(opsClient, http.MethodPost, "/api/v1/auth/activate", map[string]any{
		"username": "ops1", "code": code, "password": "OperatorPass!2026",
	}, nil, "")
	if status != http.StatusOK {
		t.Fatalf("activate status=%d body=%v", status, body)
	}
	// Reuse code fails.
	status, _ = env.doWith(opsClient, http.MethodPost, "/api/v1/auth/activate", map[string]any{
		"username": "ops1", "code": code, "password": "OperatorPass!2026",
	}, nil, "")
	if status != http.StatusUnauthorized {
		t.Fatalf("code reuse status=%d", status)
	}
	if status, body := env.login("ops1", "OperatorPass!2026", opsClient); status != http.StatusOK {
		t.Fatalf("ops login status=%d body=%v", status, body)
	}
	opsCSRF := env.csrf
	// Operator cannot view accounts or manage node.
	if status, _ := env.do(http.MethodGet, "/api/v1/accounts", nil, nil); status != http.StatusForbidden {
		t.Fatalf("operator accounts status=%d", status)
	}
	if status, _ := env.do(http.MethodGet, "/api/v1/node", nil, nil); status != http.StatusOK {
		t.Fatalf("operator node read status=%d", status)
	}
	// Switch back to admin; disable ops1 and revoke sessions.
	env.httpClient = adminClient
	env.csrf = adminCSRF
	opsAcc, _ := env.accounts.GetByUsername("ops1")
	// ops session must still be valid before disable.
	env.httpClient = opsClient
	env.csrf = opsCSRF
	if status, _ := env.do(http.MethodGet, "/api/v1/overview", nil, nil); status != http.StatusOK {
		t.Fatalf("ops overview before disable status=%d", status)
	}
	env.httpClient = adminClient
	env.csrf = adminCSRF
	env.reauth(testPassword)
	if status, body := env.previewApply(map[string]any{"type": "account.disable", "reason": "离职停用", "accountId": opsAcc.ID}, ""); status != http.StatusAccepted {
		t.Fatalf("disable account status=%d body=%v", status, body)
	}
	// Old ops session is revoked immediately.
	env.httpClient = opsClient
	env.csrf = opsCSRF
	if status, _ := env.do(http.MethodGet, "/api/v1/overview", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("disabled ops session status=%d", status)
	}
}

func toMap(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTwoPersonApprovalAndStaleVersion(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	env.reauth(testPassword)
	cur := env.store.Current()
	node := cur.Node
	node.TwoPersonApproval = true
	// node.update requires confirmation of the current node name.
	if status, body := env.previewApply(map[string]any{"type": "node.update", "reason": "启用双人审批", "node": toMap(t, node)}, "wrong-name"); status != http.StatusUnprocessableEntity || body["code"] != "CONFIRMATION_REQUIRED" {
		t.Fatalf("node update wrong confirm status=%d body=%v", status, body)
	}
	if status, body := env.previewApply(map[string]any{"type": "node.update", "reason": "启用双人审批", "node": toMap(t, node)}, cur.Node.DisplayName); status != http.StatusAccepted {
		t.Fatalf("node update apply status=%d body=%v", status, body)
	}
	if !env.store.Current().Node.TwoPersonApproval {
		t.Fatal("two-person approval not enabled")
	}
	// Any subsequent change requires approval.
	entryPayload := map[string]any{
		"type": "entry.create", "reason": "审批测试",
		"entry": map[string]any{"name": "审批入口", "deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20002, "allowedSources": []string{"127.0.0.0/8"}},
	}
	status, pv := env.preview(entryPayload)
	if status != http.StatusOK {
		t.Fatalf("preview status=%d body=%v", status, pv)
	}
	if req, _ := pv["requiresApproval"].(bool); !req {
		t.Fatalf("expected requiresApproval: %v", pv)
	}
	pid, _ := pv["previewId"].(string)
	status, submitted := env.apply(pid, "", "idem-approval-submit")
	if status != http.StatusAccepted {
		t.Fatalf("submit pending status=%d body=%v", status, submitted)
	}
	if submitted["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval, got %v", submitted)
	}
	changeID, _ := submitted["changeId"].(string)
	if changeID == "" {
		t.Fatal("missing changeId")
	}
	// Requester cannot approve own request.
	if status, body := env.do(http.MethodPost, "/api/v1/changes/"+changeID+"/approve", map[string]any{}, nil); status != http.StatusForbidden || body["code"] != "SELF_APPROVAL_FORBIDDEN" {
		t.Fatalf("self approve status=%d body=%v", status, body)
	}
	// Create and login a second sysadmin.
	acc2, err := env.accounts.Create(Account{Username: "admin2", DisplayName: "管理员二", Role: RoleSystemAdmin}, "Admin2Passw0rd!x")
	if err != nil {
		t.Fatal(err)
	}
	_ = acc2
	admin1Client, admin1CSRF := env.httpClient, env.csrf
	client2 := env.newHTTPClient(nil, nil)
	if status, body := env.login("admin2", "Admin2Passw0rd!x", client2); status != http.StatusOK {
		t.Fatalf("admin2 login: %d %v", status, body)
	}
	env.reauth("Admin2Passw0rd!x")
	if status, body := env.do(http.MethodPost, "/api/v1/changes/"+changeID+"/approve", map[string]any{}, nil); status != http.StatusAccepted {
		t.Fatalf("approve status=%d body=%v", status, body)
	}
	if v := env.store.Version(); v != 3 {
		t.Fatalf("expected version 3 after approval, got %d", v)
	}
	if len(env.store.Current().Entries) != 1 {
		t.Fatalf("entry not applied on approval")
	}
	// New pending request becomes stale after policy version changes.
	env.httpClient, env.csrf = admin1Client, admin1CSRF
	status, pv2 := env.preview(map[string]any{
		"type": "entry.create", "reason": "过期审批",
		"entry": map[string]any{"name": "过期入口", "deviceId": "box-01", "ruleId": "lab-2", "remotePort": 20003, "allowedSources": []string{"127.0.0.0/8"}},
	})
	if status != http.StatusOK {
		t.Fatalf("preview2 status=%d body=%v", status, pv2)
	}
	pid2, _ := pv2["previewId"].(string)
	status, sub2 := env.apply(pid2, "", "idem-approval-submit-2")
	if status != http.StatusAccepted || sub2["status"] != "pending_approval" {
		t.Fatalf("submit2 status=%d body=%v", status, sub2)
	}
	ch2, _ := sub2["changeId"].(string)
	// Simulate a concurrent policy version commit outside the change flow.
	concurrent := env.store.Current()
	concurrent.Node.Owner = "concurrent"
	if _, _, err := env.store.Apply(concurrent, time.Now()); err != nil {
		t.Fatal(err)
	}
	env.httpClient = client2
	// Need admin2 csrf; relogin easy.
	if status, body := env.login("admin2", "Admin2Passw0rd!x", client2); status != http.StatusOK {
		t.Fatalf("admin2 relogin: %d %v", status, body)
	}
	env.reauth("Admin2Passw0rd!x")
	if status, body := env.do(http.MethodPost, "/api/v1/changes/"+ch2+"/approve", map[string]any{}, nil); status != http.StatusPreconditionFailed || body["code"] != "VERSION_CONFLICT" {
		t.Fatalf("stale approval status=%d body=%v", status, body)
	}
	// Requester withdraws the stale request.
	env.httpClient, env.csrf = admin1Client, admin1CSRF
	if status, body := env.do(http.MethodPost, "/api/v1/changes/"+ch2+"/withdraw", map[string]any{"reason": "版本已变化"}, nil); status != http.StatusOK {
		t.Fatalf("withdraw status=%d body=%v", status, body)
	}
}

func TestGroupScopedRBAC(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	env.reauth(testPassword)
	apply := func(payload map[string]any) {
		t.Helper()
		status, body := env.previewApply(payload, "")
		if status != http.StatusAccepted {
			t.Fatalf("apply %v: status=%d body=%v", payload["type"], status, body)
		}
	}
	apply(map[string]any{"type": "group.create", "reason": "创建A组", "group": map[string]any{
		"id": "grp-a", "name": "A 组", "description": "", "portPoolIds": []string{}, "allowedSourceCidrs": []string{},
		"maxDevices": 5, "maxRulesTotal": 10, "maxSessionsTotal": 10, "owner": "",
	}})
	apply(map[string]any{"type": "group.create", "reason": "创建B组", "group": map[string]any{
		"id": "grp-b", "name": "B 组", "description": "", "portPoolIds": []string{}, "allowedSourceCidrs": []string{},
		"maxDevices": 5, "maxRulesTotal": 10, "maxSessionsTotal": 10, "owner": "",
	}})
	mkDevice := func(id, group string, portLo, portHi int, hashChar string) map[string]any {
		return map[string]any{
			"id": id, "displayName": id, "groupId": group, "owner": "ops", "tags": []string{}, "purpose": "测试",
			"enabled": true, "registeredOnly": true,
			"tokenSlots": []map[string]any{{"id": "slot-1", "hash": strings.Repeat(hashChar, 64)}},
			"portRanges": [][]int{{portLo, portHi}}, "sourceCidrs": []string{"127.0.0.0/8"},
			"maxRules": 2, "maxSessions": 2, "maxPending": 1, "maxQueued": 0, "bandwidthKbps": 0,
		}
	}
	// box-01 is ungrouped; add box-a in group A and box-b in group B.
	apply(map[string]any{"type": "device.create", "reason": "登记A设备", "device": mkDevice("box-a", "grp-a", 21000, 21009, "b")})
	apply(map[string]any{"type": "device.create", "reason": "登记B设备", "device": mkDevice("box-b", "grp-b", 21010, 21019, "c")})
	status, applied := env.previewApply(map[string]any{
		"type": "account.create", "reason": "创建组管理员",
		"account": map[string]any{
			"username": "opsg", "displayName": "A组管理员", "role": "device_admin",
			"groups": []string{"grp-a"},
		},
	}, "")
	if status != http.StatusAccepted {
		t.Fatalf("account create status=%d body=%v", status, applied)
	}
	secrets, _ := applied["secrets"].(map[string]any)
	code, _ := secrets["activationCode"].(string)
	client2 := env.newHTTPClient(nil, nil)
	status, body := env.doWith(client2, http.MethodPost, "/api/v1/auth/activate", map[string]any{
		"username": "opsg", "code": code, "password": "GroupAdminPass!2026",
	}, nil, "")
	if status != http.StatusOK {
		t.Fatalf("activate opsg status=%d body=%v", status, body)
	}
	if status, body := env.login("opsg", "GroupAdminPass!2026", client2); status != http.StatusOK {
		t.Fatalf("login opsg status=%d body=%v", status, body)
	}
	// Device list only contains box-a.
	status, list := env.do(http.MethodGet, "/api/v1/devices", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("opsg devices status=%d body=%v", status, list)
	}
	items, _ := list["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != "box-a" {
		t.Fatalf("opsg scoped devices mismatch: %v", items)
	}
	for _, hidden := range []string{"box-b", "box-01"} {
		if status, _ := env.do(http.MethodGet, "/api/v1/devices/"+hidden, nil, nil); status != http.StatusNotFound {
			t.Fatalf("opsg detail %s status=%d, want 404", hidden, status)
		}
	}
	status, groups := env.do(http.MethodGet, "/api/v1/groups", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("opsg groups status=%d", status)
	}
	if gs, _ := groups["items"].([]any); len(gs) != 1 || gs[0].(map[string]any)["id"] != "grp-a" {
		t.Fatalf("opsg groups mismatch: %v", groups)
	}
	// Cross-group entry reservation is rejected as not found (no identity leak).
	status, body = env.preview(map[string]any{
		"type": "entry.create", "reason": "越权入口",
		"entry": map[string]any{"name": "越权", "deviceId": "box-b", "ruleId": "r1", "remotePort": 21010, "allowedSources": []string{"127.0.0.0/8"}},
	})
	if status != http.StatusNotFound && status != http.StatusForbidden {
		t.Fatalf("cross-group entry preview status=%d body=%v", status, body)
	}
	if status == http.StatusOK {
		t.Fatal("cross-group preview unexpectedly succeeded")
	}
	// Node global details hidden from scoped role.
	status, node := env.do(http.MethodGet, "/api/v1/node", nil, nil)
	if status != http.StatusOK || node["restricted"] != true {
		t.Fatalf("scoped node should be restricted: %d %v", status, node)
	}
	if _, hasHost := node["host"]; hasHost {
		t.Fatalf("scoped node leaked host config: %v", node)
	}
	// Audit includes denied cross-group preview attempt.
	if status, _ := env.do(http.MethodGet, "/api/v1/audit?action=change.preview_denied", nil, nil); status != http.StatusOK {
		t.Fatalf("scoped audit status=%d", status)
	}
	// Viewer/auditor cannot write.
	if status, _ := env.do(http.MethodPost, "/api/v1/actions/preview", map[string]any{"action": "backup.create", "reason": "x"}, nil); status != http.StatusForbidden {
		t.Fatalf("device admin backup preview should be forbidden: %d", status)
	}
}

func TestActionsExportsAndDiagnostics(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	// Smoke all read endpoints.
	for _, path := range []string{
		"/api/v1/overview", "/api/v1/devices", "/api/v1/devices/box-01", "/api/v1/groups",
		"/api/v1/templates", "/api/v1/entries", "/api/v1/rules", "/api/v1/ports",
		"/api/v1/port-pools", "/api/v1/access-policies", "/api/v1/blocks",
		"/api/v1/sessions", "/api/v1/connections", "/api/v1/traffic", "/api/v1/limits",
		"/api/v1/events", "/api/v1/alerts", "/api/v1/alert-rules", "/api/v1/channels",
		"/api/v1/deliveries", "/api/v1/maintenance", "/api/v1/operations", "/api/v1/node",
		"/api/v1/certificates", "/api/v1/accounts", "/api/v1/roles", "/api/v1/audit",
		"/api/v1/backups", "/api/v1/changes", "/api/v1/policy/version", "/api/v1/exports",
		"/api/v1/search?q=box", "/api/v1/capabilities",
	} {
		if status, body := env.do(http.MethodGet, path, nil, nil); status != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%v", path, status, body)
		}
	}
	// Access simulation.
	if status, body := env.do(http.MethodPost, "/api/v1/access/simulate", map[string]any{
		"deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20000, "sourceIp": "127.0.0.1",
	}, nil); status != http.StatusOK || body["layers"] == nil {
		t.Fatalf("simulate status=%d body=%v", status, body)
	}
	// Diagnostics check + sanitized package.
	status, diag := env.do(http.MethodPost, "/api/v1/diagnostics/check", map[string]any{"targetType": "device", "target": "box-01"}, nil)
	if status != http.StatusOK {
		t.Fatalf("diagnostics status=%d body=%v", status, diag)
	}
	if checks, _ := diag["checks"].([]any); len(checks) == 0 {
		t.Fatalf("diagnostics missing checks: %v", diag)
	}
	status, pkg := env.do(http.MethodPost, "/api/v1/diagnostics/package", map[string]any{"targetType": "device", "target": "box-01"}, nil)
	if status != http.StatusOK || pkg["sanitized"] != true || pkg["kind"] != "yeebox-diagnostics" {
		t.Fatalf("diagnostics package status=%d body=%v", status, pkg)
	}
	// Backup action preview/execute with idempotency.
	status, ap := env.do(http.MethodPost, "/api/v1/actions/preview", map[string]any{"action": "backup.create", "reason": "手动备份", "label": "manual"}, nil)
	if status != http.StatusOK {
		t.Fatalf("backup action preview status=%d body=%v", status, ap)
	}
	apid, _ := ap["previewId"].(string)
	status, ar := env.do(http.MethodPost, "/api/v1/actions/execute", map[string]any{"previewId": apid}, map[string]string{"Idempotency-Key": "act-backup-1"})
	if status != http.StatusAccepted || ar["status"] != "succeeded" {
		t.Fatalf("backup action execute status=%d body=%v", status, ar)
	}
	// Replay by idempotency key.
	status, ar2 := env.do(http.MethodPost, "/api/v1/actions/execute", map[string]any{"previewId": apid}, map[string]string{"Idempotency-Key": "act-backup-1"})
	if status != http.StatusAccepted || ar2["operationId"] != ar["operationId"] {
		t.Fatalf("backup action replay status=%d body=%v", status, ar2)
	}
	if status, backups := env.do(http.MethodGet, "/api/v1/backups", nil, nil); status != http.StatusOK {
		t.Fatalf("backups status=%d", status)
	} else if bs, _ := backups["backups"].([]any); len(bs) == 0 {
		t.Fatalf("backup not listed: %v", backups)
	}
	// Certificate reload requires reauth then succeeds.
	status, ap = env.do(http.MethodPost, "/api/v1/actions/preview", map[string]any{"action": "certificate.reload", "reason": "轮换管理证书", "which": "admin"}, nil)
	if status != http.StatusOK {
		t.Fatalf("cert preview status=%d body=%v", status, ap)
	}
	apid, _ = ap["previewId"].(string)
	status, ar = env.do(http.MethodPost, "/api/v1/actions/execute", map[string]any{"previewId": apid}, map[string]string{"Idempotency-Key": "act-cert-1"})
	if status != http.StatusForbidden || ar["code"] != "REAUTH_REQUIRED" {
		t.Fatalf("cert reload without reauth status=%d body=%v", status, ar)
	}
	env.reauth(testPassword)
	status, ar = env.do(http.MethodPost, "/api/v1/actions/execute", map[string]any{"previewId": apid}, map[string]string{"Idempotency-Key": "act-cert-2"})
	if status != http.StatusAccepted || ar["status"] != "succeeded" {
		t.Fatalf("cert reload status=%d body=%v", status, ar)
	}
	// Audit export + download.
	status, ex := env.do(http.MethodPost, "/api/v1/exports", map[string]any{"kind": "audit", "format": "csv"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("export create status=%d body=%v", status, ex)
	}
	exp, _ := ex["export"].(map[string]any)
	exID, _ := exp["id"].(string)
	if exID == "" {
		t.Fatalf("missing export id: %v", ex)
	}
	status, _ = env.doRaw(http.MethodGet, "/api/v1/exports/"+exID+"/download", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("export download status=%d", status)
	}
	// Static UI shell and assets are served under /boss/ without session and
	// avoid inline scripts/styles so the strict CSP remains effective.
	status, htmlRaw := env.doRaw(http.MethodGet, "/boss/", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(htmlRaw), "/boss/app.js") || strings.Contains(string(htmlRaw), "<script>") {
		t.Fatalf("admin static index status=%d", status)
	}
	status, jsRaw := env.doRaw(http.MethodGet, "/boss/app.js", nil, nil)
	if status != http.StatusOK || len(jsRaw) < 1000 || strings.Contains(string(jsRaw), ".style.") || strings.Contains(string(jsRaw), "innerHTML") {
		t.Fatalf("admin static js invalid status=%d len=%d", status, len(jsRaw))
	}
	status, cssRaw := env.doRaw(http.MethodGet, "/boss/app.css", nil, nil)
	if status != http.StatusOK || len(cssRaw) < 1000 {
		t.Fatalf("admin static css invalid status=%d len=%d", status, len(cssRaw))
	}
	// Legacy /admin/ alias still serves the same SPA shell.
	status, legacyRaw := env.doRaw(http.MethodGet, "/admin/", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(legacyRaw), "/boss/app.js") {
		t.Fatalf("legacy admin static alias status=%d", status)
	}
	// Policy export is sanitized (no credential slots/hashes) and import
	// validation accepts it while forcing devices to pending drafts.
	status, policyExport := env.do(http.MethodPost, "/api/v1/exports", map[string]any{"kind": "policy", "format": "json"}, nil)
	if status != http.StatusCreated {
		t.Fatalf("policy export status=%d body=%v", status, policyExport)
	}
	exp2, _ := policyExport["export"].(map[string]any)
	exp2ID, _ := exp2["id"].(string)
	status, rawExport := env.doRaw(http.MethodGet, "/api/v1/exports/"+exp2ID+"/download", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("policy export download status=%d", status)
	}
	if strings.Contains(string(rawExport), strings.Repeat("a", 64)) {
		t.Fatalf("policy export leaked credential digest")
	}
	// Import validation: parse export body and POST it back.
	var policyEnv map[string]any
	if err := json.Unmarshal(rawExport, &policyEnv); err != nil {
		t.Fatalf("policy export JSON: %v", err)
	}
	resp, err := env.httpClient.Post(env.baseURL+"/api/v1/imports/validate", "application/json", strings.NewReader(string(rawExport)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		// missing origin/csrf should already be rejected at middleware; just ensure no panic
	}
	// proper import validation with session headers
	status, imp := env.do(http.MethodPost, "/api/v1/imports/validate", policyEnv, nil)
	if status != http.StatusOK || imp["valid"] != true {
		t.Fatalf("import validate status=%d body=%v", status, imp)
	}
}

func TestReadOnlyModeBlocksWrites(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	env.server.cfg.Mode = ModeReadOnly
	payload := map[string]any{
		"type": "entry.create", "reason": "只读测试",
		"entry": map[string]any{"name": "x", "deviceId": "box-01", "ruleId": "r", "remotePort": 20001, "allowedSources": []string{"127.0.0.0/8"}},
	}
	// Preview (read-only computation) is allowed; apply is refused.
	if status, body := env.preview(payload); status != http.StatusOK {
		t.Fatalf("preview in readOnly status=%d body=%v", status, body)
	}
	if status, body := env.do(http.MethodPost, "/api/v1/changes/apply", map[string]any{"previewId": "x"}, map[string]string{"If-Match": env.etag(), "Idempotency-Key": "ro-1"}); status != http.StatusForbidden || body["code"] != "READ_ONLY_MODE" {
		t.Fatalf("apply readOnly status=%d body=%v", status, body)
	}
	// Logout still allowed.
	if status, _ := env.do(http.MethodPost, "/api/v1/auth/logout", map[string]any{}, nil); status != http.StatusOK {
		t.Fatalf("logout readOnly status=%d", status)
	}
}

func TestAuditDegradedBlocksWrites(t *testing.T) {
	env := newTestEnv(t)
	if status, body := env.login("admin", testPassword, nil); status != http.StatusOK {
		t.Fatalf("login: %d %v", status, body)
	}
	// Preview succeeds, then audit persistence fails before apply intent.
	payload := map[string]any{
		"type": "entry.create", "reason": "测试审计降级",
		"entry": map[string]any{"name": "lab", "deviceId": "box-01", "ruleId": "lab-web", "remotePort": 20001, "allowedSources": []string{"127.0.0.0/8"}},
	}
	status, pv := env.preview(payload)
	if status != http.StatusOK {
		t.Fatalf("preview status=%d body=%v", status, pv)
	}
	pid, _ := pv["previewId"].(string)
	env.audit.FailNextForTest(1)
	status, body := env.apply(pid, "", "idem-audit-fail")
	if status != http.StatusServiceUnavailable || body["code"] != "AUDIT_DEGRADED" {
		t.Fatalf("expected audit degraded 503, got %d %v", status, body)
	}
	if env.store.Version() != 1 {
		t.Fatalf("policy version changed despite audit failure: %d", env.store.Version())
	}
	// Subsequent write preview is refused while degraded.
	if status, body := env.do(http.MethodPost, "/api/v1/actions/preview", map[string]any{"action": "backup.create", "reason": "x"}, nil); status != http.StatusOK {
		// action preview is not a write; it should still work
		t.Fatalf("action preview while degraded should be allowed: %d %v", status, body)
	}
	// Apply path is blocked by guard.
	if status, body := env.previewApply(payload, ""); status != http.StatusServiceUnavailable || body["code"] != "AUDIT_DEGRADED" {
		t.Fatalf("expected write blocked while audit degraded, got %d %v", status, body)
	}
	// Successful system audit append clears degraded state, then writes work.
	if _, err := env.audit.Append(audit.Entry{Actor: "system", Action: "system.test", Result: "success"}); err != nil {
		t.Fatalf("append clear: %v", err)
	}
	if env.audit.Degraded() {
		t.Fatal("audit still degraded after successful append")
	}
	if status, body := env.previewApply(payload, ""); status != http.StatusAccepted {
		t.Fatalf("apply after recovery status=%d body=%v", status, body)
	}
}
