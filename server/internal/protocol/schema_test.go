package protocol

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	testCID    = "0123456789abcdef0123456789abcdef"
	testSID    = "fedcba9876543210fedcba9876543210"
	testTicket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func jsonFrameRaw(t Type, reqID uint32, body string) []byte {
	return frameWithHeader(t, reqID, uint32(len(body)), []byte(body))
}

func mustDecode(t *testing.T, tp Type, reqID uint32, body string) Message {
	t.Helper()
	m, err := DecodeBody(tp, []byte(body), reqID)
	if err != nil {
		t.Fatalf("DecodeBody(%v): %v", tp, err)
	}
	return m
}

func expectReason(t *testing.T, tp Type, reqID uint32, body string, want string) {
	t.Helper()
	_, err := DecodeBody(tp, []byte(body), reqID)
	if err == nil {
		t.Fatalf("expected %s, body accepted: %s", want, body)
	}
	if ReasonOf(err) != want {
		t.Fatalf("reason %q (%v), want %s; body=%s", ReasonOf(err), err, want, body)
	}
}

func withoutKey(t *testing.T, body, key string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("unmarshal base: %v", err)
	}
	delete(m, key)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStrictJSONSyntax(t *testing.T) {
	validAuth := `{"deviceId":"box-01","deviceToken":"` + testTicket + `","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":4,"maxPending":2}}`
	mustDecode(t, TypeAuth, 1, validAuth)
	mustDecode(t, TypeAuth, 1, "  {\n \"deviceId\" : \"box-01\" ,\t\"deviceToken\":\""+testTicket+"\",\"firmware\":\"2.0.0\",\"capacity\":{\"maxRules\":32,\"maxSessions\":4,\"maxPending\":2} }\n")

	jsonBad := []string{
		`[]`,
		`"x"`,
		`123`,
		`null`,
		`{} {}`,
		`{} trailing`,
		`{"deviceId":"box-01"`,
		`{`,
		`{"deviceId":"box-01","deviceToken":"` + testTicket + `","firmware":"2.0.0","capacity":{"maxRules":32,"maxRules":33,"maxSessions":4,"maxPending":2}}`,
		`{"deviceId":"box-01","deviceId":"box-02","deviceToken":"` + testTicket + `","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":4,"maxPending":2}}`,
		"\xff\xfe",
	}
	for _, body := range jsonBad {
		expectReason(t, TypeAuth, 1, body, ReasonJSON)
	}
	// Duplicate keys deep inside RULE_SYNC.
	dupRule := `{"rev":1,"rules":[{"id":"r1","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":1,"idleTimeoutSec":60,"bandwidthKbps":0,"idleTimeoutSec":61}]}`
	expectReason(t, TypeRuleSync, 3, dupRule, ReasonJSON)
	// Duplicate key inside RawMessage boundPort object (not an integer anyway),
	// and nested duplicate inside an unknown object field.
	expectReason(t, TypeRuleResult, 3, `{"rev":1,"results":[{"id":"r1","gen":1,"code":"OK","boundPort":{"a":1,"a":2}}]}`, ReasonJSON)
	// Invalid UTF-8 inside a JSON string.
	expectReason(t, TypePing, 1, "{\"x\":\"\xff\"}", ReasonJSON)
}

func TestStrictJSONFieldRules(t *testing.T) {
	validAuth := `{"deviceId":"box-01","deviceToken":"` + testTicket + `","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":4,"maxPending":2}}`
	// Unknown field top-level and nested.
	expectReason(t, TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","x":1,"capacity":{"maxRules":32,"maxSessions":4,"maxPending":2}}`, ReasonSchema)
	expectReason(t, TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":4,"maxPending":2,"x":1}}`, ReasonSchema)
	// Case mismatch for top-level and nested keys.
	expectReason(t, TypeAuth, 1, `{"DeviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":4,"maxPending":2}}`, ReasonSchema)
	expectReason(t, TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":4,"MaxPending":2}}`, ReasonSchema)
	// Missing required fields.
	for _, k := range []string{"deviceId", "deviceToken", "firmware", "capacity"} {
		expectReason(t, TypeAuth, 1, withoutKey(t, validAuth, k), ReasonSchema)
	}
	for _, k := range []string{"maxRules", "maxSessions", "maxPending"} {
		body := strings.Replace(validAuth, `"`+k+`":`, `"removed_`+k+`":`, 1)
		_ = body
		var m map[string]any
		_ = json.Unmarshal([]byte(validAuth), &m)
		capm := m["capacity"].(map[string]any)
		delete(capm, k)
		b, _ := json.Marshal(m)
		expectReason(t, TypeAuth, 1, string(b), ReasonSchema)
	}
	// Null for required fields (including booleans and integers).
	for _, k := range []string{"deviceId", "deviceToken", "firmware", "capacity", "x"} {
		body := strings.Replace(validAuth, `"`+k+`":`, `"`+k+`":null,"z_`+k+`":`, 1)
		if k == "x" {
			body = validAuth[:len(validAuth)-1] + `,"x":null}`
		}
		expectReason(t, TypeAuth, 1, body, ReasonSchema)
	}
	// Wrong JSON types.
	expectReason(t, TypeAuth, 1, `{"deviceId":1,"deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":4,"maxPending":2}}`, ReasonSchema)
	expectReason(t, TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":"32","maxSessions":4,"maxPending":2}}`, ReasonSchema)
	expectReason(t, TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":32.0,"maxSessions":4,"maxPending":2}}`, ReasonSchema)
	expectReason(t, TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":1e2,"maxSessions":4,"maxPending":2}}`, ReasonSchema)
	expectReason(t, TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"`+testTicket+`","firmware":"2.0.0","capacity":{"maxRules":true,"maxSessions":4,"maxPending":2}}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rev":-1,"rules":[]}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rev":4294967296,"rules":[]}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rev":1.5,"rules":[]}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rev":1,"rules":null}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rev":1}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rules":[]}`, ReasonSchema)
	// Unknown field for PING / PONG.
	expectReason(t, TypePing, 1, `{"x":1}`, ReasonSchema)
	expectReason(t, TypePong, 1, `{"x":1}`, ReasonSchema)
}

func TestSchemaFieldValidation(t *testing.T) {
	authBase := func(id, token, fw string) string {
		return `{"deviceId":"` + id + `","deviceToken":"` + token + `","firmware":"` + fw + `","capacity":{"maxRules":32,"maxSessions":4,"maxPending":2}}`
	}
	cases := []struct {
		name string
		tp   Type
		req  uint32
		body string
	}{
		{"auth_id_upper", TypeAuth, 1, authBase("Box-01", testTicket, "2.0.0")},
		{"auth_id_empty", TypeAuth, 1, authBase("", testTicket, "2.0.0")},
		{"auth_id_too_long", TypeAuth, 1, authBase(strings.Repeat("a", 33), testTicket, "2.0.0")},
		{"auth_id_leading_dash", TypeAuth, 1, authBase("-box", testTicket, "2.0.0")},
		{"auth_token_short", TypeAuth, 1, authBase("box-01", testTicket[:42], "2.0.0")},
		{"auth_token_bad_char", TypeAuth, 1, authBase("box-01", "+"+testTicket[1:], "2.0.0")},
		{"auth_token_noncanonical", TypeAuth, 1, authBase("box-01", testTicket[:42]+"B", "2.0.0")},
		{"auth_firmware_empty", TypeAuth, 1, authBase("box-01", testTicket, "")},
		{"auth_firmware_space", TypeAuth, 1, authBase("box-01", testTicket, "2.0 beta")},
		{"auth_firmware_long", TypeAuth, 1, authBase("box-01", testTicket, strings.Repeat("1", 65))},
		{"auth_capacity_zero", TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"` + testTicket + `","firmware":"2.0.0","capacity":{"maxRules":0,"maxSessions":4,"maxPending":2}}`},
		{"auth_capacity_neg", TypeAuth, 1, `{"deviceId":"box-01","deviceToken":"` + testTicket + `","firmware":"2.0.0","capacity":{"maxRules":32,"maxSessions":-4,"maxPending":2}}`},
		{"probe_invalid", TypeProbe, 1, authBase("box-01", "bad", "2.0.0")},
		{"ping_unknown", TypePing, 1, `{"a":1}`},
		{"open_bad_control_upper", TypeOpen, 0, `{"controlId":"0123456789ABCDEF0123456789abcdef","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"203.0.113.8","peerPort":1234}`},
		{"open_bad_control_len", TypeOpen, 0, `{"controlId":"0123","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"203.0.113.8","peerPort":1234}`},
		{"open_bad_rule", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"R1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"203.0.113.8","peerPort":1234}`},
		{"open_gen_zero", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":0,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"203.0.113.8","peerPort":1234}`},
		{"open_bad_session", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"xyz","ticket":"` + testTicket + `","peerIp":"203.0.113.8","peerPort":1234}`},
		{"open_bad_ticket", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"short","peerIp":"203.0.113.8","peerPort":1234}`},
		{"open_ipv6_peer", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"::1","peerPort":1234}`},
		{"open_ipv4_in_ipv6", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"::ffff:127.0.0.1","peerPort":1234}`},
		{"open_ip_leading_zero", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"203.0.113.008","peerPort":1234}`},
		{"open_port_zero", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"203.0.113.8","peerPort":0}`},
		{"open_port_big", TypeOpen, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"` + testTicket + `","peerIp":"203.0.113.8","peerPort":65536}`},
		{"open_error_bad_code", TypeOpenError, 0, `{"sessionId":"` + testSID + `","code":"target_refused"}`},
		{"open_error_unknown", TypeOpenError, 0, `{"sessionId":"` + testSID + `","code":"TARGET_REFUSED","extra":1}`},
		{"cancel_bad_sid", TypeCancel, 0, `{"sessionId":"abc","code":"IDLE_TIMEOUT"}`},
		{"rst_bad_code", TypeRst, 0, `{"code":"io_error"}`},
		{"rst_missing_code", TypeRst, 0, `{}`},
		{"error_missing_retryable", TypeError, 9, `{"code":"AUTH_FAILED"}`},
		{"error_null_retryable", TypeError, 9, `{"code":"AUTH_FAILED","retryable":null}`},
		{"error_bad_code", TypeError, 9, `{"code":"auth_failed","retryable":false}`},
		{"error_extra", TypeError, 9, `{"code":"AUTH_FAILED","retryable":false,"message":"x"}`},
		{"bind_bad_ticket", TypeBind, 5, `{"controlId":"` + testCID + `","ruleId":"r1","gen":1,"sessionId":"` + testSID + `","ticket":"bad"}`},
		{"bind_missing_gen", TypeBind, 5, `{"controlId":"` + testCID + `","ruleId":"r1","sessionId":"` + testSID + `","ticket":"` + testTicket + `"}`},
		{"ready_bad_sid", TypeReady, 5, `{"sessionId":"zz"}`},
		{"stats_seq_zero", TypeStats, 0, `{"controlId":"` + testCID + `","seq":0,"queued":0,"pending":0,"active":1,"queueTimeouts":0,"quotaDrops":0,"aclDrops":0,"pairTimeouts":0}`},
		{"stats_negative_gauge", TypeStats, 0, `{"controlId":"` + testCID + `","seq":1,"queued":-1,"pending":0,"active":1,"queueTimeouts":0,"quotaDrops":0,"aclDrops":0,"pairTimeouts":0}`},
		{"stats_negative_counter", TypeStats, 0, `{"controlId":"` + testCID + `","seq":1,"queued":0,"pending":0,"active":1,"queueTimeouts":-1,"quotaDrops":0,"aclDrops":0,"pairTimeouts":0}`},
		{"stats_float_counter", TypeStats, 0, `{"controlId":"` + testCID + `","seq":1,"queued":0,"pending":0,"active":1,"queueTimeouts":1.5,"quotaDrops":0,"aclDrops":0,"pairTimeouts":0}`},
		{"stats_missing_counter", TypeStats, 0, `{"controlId":"` + testCID + `","seq":1,"queued":0,"pending":0,"active":1,"queueTimeouts":0,"quotaDrops":0,"aclDrops":0}`},
		{"rule_down_bad_gen", TypeRuleDown, 0, `{"controlId":"` + testCID + `","ruleId":"r1","gen":0,"code":"LISTENER_FAILED"}`},
		{"auth_ok_bad_heartbeat", TypeAuthOK, 1, authOKBody("14", "45")},
		{"auth_ok_bad_dead", TypeAuthOK, 1, authOKBody("15", "44")},
		{"auth_ok_bad_control", TypeAuthOK, 1, `{"controlId":"bad","heartbeatSec":15,"deadSec":45,"limits":` + limitsJSON() + `}`},
		{"probe_ok_missing_limits", TypeProbeOK, 1, `{}`},
		{"probe_ok_extra", TypeProbeOK, 1, `{"limits":` + limitsJSON() + `,"x":1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expectReason(t, tc.tp, tc.req, tc.body, ReasonSchema)
		})
	}
}

func limitsJSON() string {
	return `{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":4}`
}

func authOKBody(hb, dead string) string {
	return `{"controlId":"` + testCID + `","heartbeatSec":` + hb + `,"deadSec":` + dead + `,"limits":` + limitsJSON() + `}`
}

func TestLimitsSchema(t *testing.T) {
	base := `{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":4}`
	mustDecode(t, TypeProbeOK, 2, `{"limits":`+base+`}`)
	bad := []string{
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":5,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":0,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":5}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":5}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":2001,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":-1,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":63,"queueTimeoutMs":1500,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":100001,"queueTimeoutMs":1500,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":0,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":0,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":4}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":4096,"queueTimeoutMs":1500,"maxQueued":4,"extra":1}`,
	}
	for i, b := range bad {
		expectReason(t, TypeProbeOK, 2, `{"limits":`+b+`}`, ReasonSchema)
		_ = i
	}
	// Limits sub-field cases.
	limitBad := []string{
		`{"portRanges":[],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[1024,2000],[1500,3000]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[1023,2000]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[2000,1999]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[18080]],"sourceCidrs":["203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":[],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/24"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["0.0.0.0/0"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["2001:db8::/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["::ffff:203.0.113.8/128"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
		`{"portRanges":[[18080,18089]],"sourceCidrs":["203.0.113.8/32","203.0.113.8/32"],"maxRules":10,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}`,
	}
	for _, l := range limitBad {
		expectReason(t, TypeProbeOK, 2, `{"limits":`+l+`}`, ReasonSchema)
	}
	// Boundary values accepted.
	mustDecode(t, TypeProbeOK, 2, `{"limits":{"portRanges":[[1024,65535]],"sourceCidrs":["0.0.0.0/1","203.0.113.8/32"],"maxRules":4096,"maxSessions":1024,"maxPending":1024,"bandwidthKbps":0,"queueTimeoutMs":0,"maxQueued":0}}`)
	mustDecode(t, TypeProbeOK, 2, `{"limits":{"portRanges":[[1024,65535]],"sourceCidrs":["203.0.113.8/32"],"maxRules":1,"maxSessions":1,"maxPending":1,"bandwidthKbps":64,"queueTimeoutMs":2000,"maxQueued":1}}`)
}

func TestRuleSyncSchema(t *testing.T) {
	rule := `{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`
	mustDecode(t, TypeRuleSync, 3, `{"rev":1,"rules":[`+rule+`]}`)
	mustDecode(t, TypeRuleSync, 3, `{"rev":1,"rules":[]}`)
	// Empty allowedSources is structurally valid (RULE_SYNC handler rejects as ACL_DENIED).
	mustDecode(t, TypeRuleSync, 3, `{"rev":1,"rules":[{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":[],"maxSessions":2,"idleTimeoutSec":30,"bandwidthKbps":64}]}`)
	mustDecode(t, TypeRuleSync, 3, `{"rev":4294967295,"rules":[{"id":"a","gen":4294967295,"remotePort":1024,"allowedSources":["0.0.0.0/1"],"maxSessions":1,"idleTimeoutSec":86400,"bandwidthKbps":100000}]}`)

	badRules := []string{
		`{"id":"lab-web","gen":0,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":1023,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":65536,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/24"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["0.0.0.0/0"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32","203.0.113.9/32","203.0.113.10/32","203.0.113.11/32","203.0.113.12/32","203.0.113.13/32","203.0.113.14/32","203.0.113.15/32","203.0.113.16/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":0,"idleTimeoutSec":60,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":29,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":86401,"bandwidthKbps":0}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":1}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":100001}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0,"name":"x"}`,
		`{"id":"lab-web","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0,"targetHost":"192.168.1.2"}`,
		`{"id":"Lab","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}`,
	}
	for _, r := range badRules {
		expectReason(t, TypeRuleSync, 3, `{"rev":1,"rules":[`+r+`]}`, ReasonSchema)
	}
	// Duplicate id/gen keys inside a rule.
	expectReason(t, TypeRuleSync, 3, `{"rev":1,"rules":[{"id":"lab-web","id":"x","gen":1,"remotePort":18080,"allowedSources":["203.0.113.8/32"],"maxSessions":2,"idleTimeoutSec":60,"bandwidthKbps":0}]}`, ReasonJSON)
	// Missing rules / rev.
	expectReason(t, TypeRuleSync, 3, `{"rev":1}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rules":[]}`, ReasonSchema)
	expectReason(t, TypeRuleSync, 3, `{"rev":0,"rules":[]}`, ReasonSchema)
}

func TestRuleResultSchema(t *testing.T) {
	mustDecode(t, TypeRuleResult, 3, `{"rev":1,"results":[{"id":"lab-web","gen":1,"code":"OK","boundPort":18080}]}`)
	mustDecode(t, TypeRuleResult, 3, `{"rev":1,"results":[]}`)
	for _, code := range []string{"PORT_DENIED", "ACL_DENIED", "QUOTA_EXCEEDED", "PORT_IN_USE", "LISTENER_FAILED"} {
		mustDecode(t, TypeRuleResult, 3, `{"rev":1,"results":[{"id":"r","gen":1,"code":"`+code+`","boundPort":null}]}`)
	}
	bad := []string{
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"OK","boundPort":null}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"OK"}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"PORT_IN_USE","boundPort":18080}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"PORT_IN_USE"}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"OK","boundPort":1023}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"OK","boundPort":65536}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"OK","boundPort":"18080"}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"OK","boundPort":18080.0}]}`,
		`{"rev":1,"results":[{"id":"r","gen":1,"code":"BAD_SNAPSHOT","boundPort":null}]}`,
		`{"rev":0,"results":[]}`,
		`{"rev":1}`,
	}
	for _, b := range bad {
		expectReason(t, TypeRuleResult, 3, b, ReasonSchema)
	}
}

func TestAuthOKAndProbeOKValid(t *testing.T) {
	mustDecode(t, TypeAuthOK, 1, authOKBody("15", "45"))
	mustDecode(t, TypeProbeOK, 2, `{"limits":`+limitsJSON()+`}`)
}

func TestDecodeBodyDataFin(t *testing.T) {
	m, err := DecodeBody(TypeData, []byte{0, 255, 65}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.(*Data).Payload, []byte{0, 255, 65}) {
		t.Fatal("data payload mismatch")
	}
	m, err = DecodeBody(TypeFin, nil, 0)
	if err != nil || m.FrameType() != TypeFin {
		t.Fatalf("FIN decode: %v", err)
	}
}

func TestValidators(t *testing.T) {
	if !ValidID("a") || !ValidID("box-01") || !ValidID(strings.Repeat("a", 32)) {
		t.Error("valid IDs rejected")
	}
	for _, s := range []string{"", "A", "-a", "_a", "a b", strings.Repeat("a", 33), "a.b"} {
		if ValidID(s) {
			t.Errorf("invalid ID accepted: %q", s)
		}
	}
	if !ValidHex32(testCID) || ValidHex32(strings.ToUpper(testCID)) || ValidHex32(testCID[:31]) {
		t.Error("hex32 validation")
	}
	if !ValidTicket(testTicket) || ValidTicket(testTicket[:42]+"B") || ValidTicket(testTicket[:42]) {
		t.Error("ticket validation")
	}
	if !ValidCode("AUTH_FAILED") || !ValidCode("X") || ValidCode("auth") || ValidCode("A-B") || ValidCode(strings.Repeat("A", 41)) {
		t.Error("code validation")
	}
	if _, ok := ParseIPv4Prefix("203.0.113.8/32"); !ok {
		t.Error("valid /32 rejected")
	}
	if _, ok := ParseIPv4Prefix("203.0.113.8/24"); ok {
		t.Error("non-masked prefix accepted")
	}
	if _, ok := ParseIPv4Prefix("0.0.0.0/0"); ok {
		t.Error("/0 accepted")
	}
	if _, ok := ParseIPv4Prefix("::ffff:203.0.113.8/128"); ok {
		t.Error("IPv4-in-IPv6 accepted")
	}
	if _, ok := ParseCanonicalIPv4("127.0.0.1"); !ok {
		t.Error("canonical IPv4 rejected")
	}
	if _, ok := ParseCanonicalIPv4("127.0.0.01"); ok {
		t.Error("non-canonical IPv4 accepted")
	}
}
