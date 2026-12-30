#!/usr/bin/env python3
"""Generate tests/protocol/vectors.json shared by C and Go protocol tests."""
import json
import os

MAGIC = 0x5942
VERSION = 1

TYPES = {
    "AUTH": 0x01,
    "AUTH_OK": 0x02,
    "PROBE": 0x03,
    "PROBE_OK": 0x04,
    "PING": 0x05,
    "PONG": 0x06,
    "RULE_SYNC": 0x10,
    "RULE_RESULT": 0x11,
    "OPEN": 0x20,
    "OPEN_ERROR": 0x21,
    "CANCEL": 0x22,
    "STATS": 0x23,
    "RULE_DOWN": 0x24,
    "BIND": 0x30,
    "READY": 0x31,
    "DATA": 0x40,
    "FIN": 0x41,
    "RST": 0x42,
    "ERROR": 0x7F,
}

CONTROL_ID = "0123456789abcdef0123456789abcdef"
SESSION_ID = "fedcba9876543210fedcba9876543210"
TICKET = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"  # 43 chars base64url


def frame(ftype, request_id, body: bytes) -> str:
    header = (
        MAGIC.to_bytes(2, "big")
        + bytes([VERSION, ftype])
        + request_id.to_bytes(4, "big")
        + len(body).to_bytes(4, "big")
    )
    return (header + body).hex()


def jframe(ftype, request_id, obj) -> tuple[str, str]:
    body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return body.decode("utf-8"), frame(ftype, request_id, body)


limits = {
    "portRanges": [[18080, 18089]],
    "sourceCidrs": ["203.0.113.8/32"],
    "maxRules": 10,
    "maxSessions": 4,
    "maxPending": 2,
    "bandwidthKbps": 4096,
    "queueTimeoutMs": 1500,
    "maxQueued": 4,
}
capacity = {"maxRules": 32, "maxSessions": 4, "maxPending": 2}
auth = {
    "deviceId": "box-01",
    "deviceToken": TICKET,
    "firmware": "2.0.0",
    "capacity": capacity,
}

valid = []


def add(name, ftype_name, request_id, obj=None, raw_body: bytes = None):
    t = TYPES[ftype_name]
    if raw_body is not None:
        body_bytes = raw_body
        body_text = raw_body.decode("latin1")
    else:
        body_text, _ = jframe(t, request_id, obj)
        body_bytes = body_text.encode("utf-8")
    valid.append(
        {
            "name": name,
            "type": t,
            "typeName": ftype_name,
            "requestId": request_id,
            "body": body_text,
            "frameHex": frame(t, request_id, body_bytes),
        }
    )


add("auth", "AUTH", 1, auth)
add(
    "auth_ok",
    "AUTH_OK",
    1,
    {"controlId": CONTROL_ID, "heartbeatSec": 15, "deadSec": 45, "limits": limits},
)
add("probe", "PROBE", 2, dict(auth, deviceId="box-02"))
add("probe_ok", "PROBE_OK", 2, {"limits": limits})

# Domain-mode auth/limits vectors (no portRanges/sourceCidrs; 30/90 heartbeat).
domain_limits = {
    "maxRules": 16,
    "maxSessions": 4,
    "maxPending": 2,
    "bandwidthKbps": 0,
    "queueTimeoutMs": 1500,
    "maxQueued": 4,
}
domain_id = "a2b3c4d5e6f7g2h3"
domain_auth = {
    "deviceId": domain_id,
    "deviceToken": TICKET,
    "firmware": "2.1.0",
    "capacity": {"maxRules": 16, "maxSessions": 4, "maxPending": 2},
    "mode": "domain",
}
add("auth_domain", "AUTH", 1, domain_auth)
add(
    "auth_ok_domain",
    "AUTH_OK",
    1,
    {
        "controlId": CONTROL_ID,
        "heartbeatSec": 30,
        "deadSec": 90,
        "limits": domain_limits,
        "mode": "domain",
    },
)
add("probe_domain", "PROBE", 2, dict(domain_auth, deviceId="b2c3d4e5f6g7h2i3"))
add("probe_ok_domain", "PROBE_OK", 2, {"limits": domain_limits, "mode": "domain"})
# exact vector from the specification
valid.append(
    {
        "name": "ping_spec",
        "type": TYPES["PING"],
        "typeName": "PING",
        "requestId": 1,
        "body": "{}",
        "frameHex": "5942010500000001000000027b7d",
    }
)
add("ping", "PING", 7, {})
add("pong", "PONG", 7, {})
rule_sync_body = {
    "rev": 1,
    "rules": [
        {
            "id": "lab-web",
            "gen": 1,
            "remotePort": 18080,
            "allowedSources": ["203.0.113.8/32"],
            "maxSessions": 2,
            "idleTimeoutSec": 60,
            "bandwidthKbps": 0,
        }
    ],
}
add("rule_sync", "RULE_SYNC", 3, rule_sync_body)
add(
    "rule_sync_empty",
    "RULE_SYNC",
    4,
    {"rev": 2, "rules": []},
)
add(
    "rule_result",
    "RULE_RESULT",
    3,
    {
        "rev": 1,
        "results": [
            {"id": "lab-web", "gen": 1, "code": "OK", "boundPort": 18080}
        ],
    },
)
add(
    "rule_result_rejected",
    "RULE_RESULT",
    3,
    {
        "rev": 1,
        "results": [
            {"id": "lab-web", "gen": 1, "code": "PORT_IN_USE", "boundPort": None}
        ],
    },
)
add(
    "rule_sync_domain",
    "RULE_SYNC",
    3,
    {
        "rev": 7,
        "rules": [
            {
                "id": "r7k2pm",
                "gen": 7,
                "serviceType": "http",
                "subdomain": "office-web",
                "maxSessions": 2,
                "idleTimeoutSec": 60,
                "bandwidthKbps": 0,
            },
            {
                "id": "nas-https",
                "gen": 7,
                "serviceType": "https",
                "subdomain": "nas",
                "tlsName": "nas.home.example",
                "maxSessions": 1,
                "idleTimeoutSec": 120,
                "bandwidthKbps": 0,
            },
        ],
    },
)
add(
    "rule_sync_domain_auto",
    "RULE_SYNC",
    6,
    {
        "rev": 3,
        "rules": [
            {
                "id": "ssh-box",
                "gen": 3,
                "serviceType": "tcp",
                "maxSessions": 1,
                "idleTimeoutSec": 300,
                "bandwidthKbps": 0,
            }
        ],
    },
)
add(
    "rule_result_domain",
    "RULE_RESULT",
    3,
    {
        "rev": 7,
        "results": [
            {
                "id": "r7k2pm",
                "gen": 7,
                "code": "OK",
                "publicHost": "office-web.link.pubapp.dev",
            }
        ],
    },
)
add(
    "rule_result_domain_rejected",
    "RULE_RESULT",
    3,
    {
        "rev": 7,
        "results": [
            {"id": "r7k2pm", "gen": 7, "code": "DOMAIN_IN_USE", "publicHost": None}
        ],
    },
)
add(
    "open",
    "OPEN",
    0,
    {
        "controlId": CONTROL_ID,
        "ruleId": "lab-web",
        "gen": 1,
        "sessionId": SESSION_ID,
        "ticket": TICKET,
        "peerIp": "203.0.113.8",
        "peerPort": 54321,
    },
)
add("open_error", "OPEN_ERROR", 0, {"sessionId": SESSION_ID, "code": "TARGET_REFUSED"})
add("cancel", "CANCEL", 0, {"sessionId": SESSION_ID, "code": "IDLE_TIMEOUT"})
add(
    "stats",
    "STATS",
    0,
    {
        "controlId": CONTROL_ID,
        "seq": 1,
        "queued": 0,
        "pending": 0,
        "active": 1,
        "queueTimeouts": 0,
        "quotaDrops": 0,
        "aclDrops": 0,
        "pairTimeouts": 0,
    },
)
add(
    "rule_down",
    "RULE_DOWN",
    0,
    {
        "controlId": CONTROL_ID,
        "ruleId": "lab-web",
        "gen": 1,
        "code": "LISTENER_FAILED",
    },
)
add(
    "bind",
    "BIND",
    5,
    {
        "controlId": CONTROL_ID,
        "ruleId": "lab-web",
        "gen": 1,
        "sessionId": SESSION_ID,
        "ticket": TICKET,
    },
)
add("ready", "READY", 5, {"sessionId": SESSION_ID})
# exact DATA / FIN vectors from the specification
valid.append(
    {
        "name": "data_spec",
        "type": TYPES["DATA"],
        "typeName": "DATA",
        "requestId": 0,
        "body": "",
        "bodyHex": "00ff41",
        "frameHex": "59420140000000000000000300ff41",
    }
)
add("data_empty_byte", "DATA", 0, raw_body=b"\x00")
add("rst", "RST", 0, {"code": "IO_ERROR"})
valid.append(
    {
        "name": "fin_spec",
        "type": TYPES["FIN"],
        "typeName": "FIN",
        "requestId": 0,
        "body": "",
        "frameHex": "594201410000000000000000",
    }
)
add("error", "ERROR", 9, {"code": "AUTH_FAILED", "retryable": False})
add("error_generic", "ERROR", 10, {"code": "PROTOCOL_ERROR", "retryable": False})
# boundary sizes: max DATA body and max JSON body
valid.append(
    {
        "name": "data_max_4096",
        "type": TYPES["DATA"],
        "typeName": "DATA",
        "requestId": 0,
        "body": "",
        "bodyBytes": 4096,
        "frameHex": frame(0x40, 0, b"\x5a" * 4096),
    }
)

# crafted invalid frames (frame-level and body-level)
invalid = []


def inv(name, hexstr, reason):
    invalid.append({"name": name, "frameHex": hexstr, "reason": reason})


h = lambda t, rid, n: frame(t, rid, b"")[:24]  # first 12 bytes only
inv("bad_magic", "5943010500000001000000027b7d", "MAGIC")
inv("bad_version", "5942020500000001000000027b7d", "VERSION")
inv("unknown_type", "5942017e00000000000000027b7d", "TYPE")
inv("truncated_header", "59420105000000010000", "TRUNCATED")
inv("truncated_body", "5942010500000001000000027b", "TRUNCATED")
inv("empty_json_body", "594201050000000100000000", "LENGTH")
inv("fin_nonzero_len", "5942014100000000000000027b7d", "LENGTH")
inv("data_zero_len", "594201400000000000000000", "LENGTH")
inv(
    "data_too_large",
    frame(0x40, 0, b"\x41" * 4097),
    "LENGTH",
)
inv(
    "json_too_large",
    frame(0x05, 1, b"{" + b" " * 8191 + b"}"),
    "LENGTH",
)
inv(
    "control_message_too_large",
    frame(0x05, 1, b'{"x":"' + b"a" * 1025 + b'"}'),
    "LENGTH",
)
inv(
    "ping_unknown_field",
    frame(0x05, 1, b'{"x":1}'),
    "SCHEMA",
)
inv(
    "duplicate_key",
    frame(0x20, 0, b'{"sessionId":"a","sessionId":"b"}'),
    "JSON",
)
inv(
    "trailing_json",
    frame(0x05, 1, b"{}x"),
    "JSON",
)
inv(
    "non_object_json",
    frame(0x05, 1, b"[]"),
    "JSON",
)
inv(
    "control_bad_request_id",
    frame(0x05, 0, b"{}"),
    "REQUEST_ID",
)
inv(
    "domain_rule_mixed_fields",
    frame(
        0x10,
        3,
        b'{"rev":1,"rules":[{"id":"r1","gen":1,"serviceType":"http","remotePort":80,'
        b'"maxSessions":1,"idleTimeoutSec":60,"bandwidthKbps":0}]}',
    ),
    "SCHEMA",
)
inv(
    "legacy_rule_with_service_type",
    frame(
        0x10,
        3,
        b'{"rev":1,"rules":[{"id":"r1","gen":1,"serviceType":"http",'
        b'"allowedSources":["203.0.113.8/32"],"maxSessions":1,"idleTimeoutSec":60,'
        b'"bandwidthKbps":0}]}',
    ),
    "SCHEMA",
)
inv(
    "domain_auth_bad_id",
    frame(
        0x01,
        1,
        b'{"deviceId":"box-01","deviceToken":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",'
        b'"firmware":"2.0.0","capacity":{"maxRules":16,"maxSessions":4,"maxPending":2},'
        b'"mode":"domain"}',
    ),
    "SCHEMA",
)
inv(
    "domain_auth_ok_with_port_ranges",
    frame(
        0x02,
        1,
        b'{"controlId":"0123456789abcdef0123456789abcdef","heartbeatSec":30,"deadSec":90,'
        b'"limits":{"portRanges":[[18080,18089]],"maxRules":16,"maxSessions":4,'
        b'"maxPending":2,"bandwidthKbps":0,"queueTimeoutMs":1500,"maxQueued":4},'
        b'"mode":"domain"}',
    ),
    "SCHEMA",
)
inv(
    "domain_auth_ok_bad_heartbeat",
    frame(
        0x02,
        1,
        b'{"controlId":"0123456789abcdef0123456789abcdef","heartbeatSec":15,"deadSec":45,'
        b'"limits":{"maxRules":16,"maxSessions":4,"maxPending":2,"bandwidthKbps":0,'
        b'"queueTimeoutMs":1500,"maxQueued":4},"mode":"domain"}',
    ),
    "SCHEMA",
)
inv(
    "rule_result_mixed_fields",
    frame(
        0x11,
        3,
        b'{"rev":1,"results":[{"id":"r1","gen":1,"code":"OK","boundPort":18080,'
        b'"publicHost":"r1.link.pubapp.dev"}]}',
    ),
    "SCHEMA",
)

out = {
    "protocol": "YB/1",
    "magic": MAGIC,
    "version": VERSION,
    "types": TYPES,
    "valid": valid,
    "invalid": invalid,
}
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "vectors.json"), "w", encoding="utf-8", newline="\n") as f:
    json.dump(out, f, ensure_ascii=False, indent=2)
    f.write("\n")
print("wrote", len(valid), "valid and", len(invalid), "invalid vectors")
