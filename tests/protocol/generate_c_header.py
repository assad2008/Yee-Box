#!/usr/bin/env python3
"""Generate tests/protocol/vectors_c.h from vectors.json for the C test harness."""
import json
import os

here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "vectors.json"), encoding="utf-8") as f:
    data = json.load(f)


def c_bytes(hexstr):
    raw = bytes.fromhex(hexstr)
    return ", ".join(f"0x{b:02x}" for b in raw), len(raw), raw


def cstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


out = []
out.append("/* Auto-generated from vectors.json by generate_c_header.py */")
out.append("#pragma once")
out.append("#include <stdint.h>")
out.append("#include <stddef.h>")
out.append("typedef struct { const char *name; uint8_t type; uint32_t request_id;")
out.append("  const uint8_t *frame; size_t frame_len; const char *body; size_t body_len;")
out.append("  const char *body_hex; } c_vector_t;")
out.append("")
out.append("static const c_vector_t k_valid_vectors[] = {")
for v in data["valid"]:
    arr, n, raw = c_bytes(v["frameHex"])
    body = v.get("body", "")
    # For binary DATA vectors body is empty and body_hex carries payload.
    body_bytes = b""
    if v["type"] not in (0x40,):
        body_bytes = body.encode("latin1") if isinstance(body, str) else b""
    barr = ", ".join(f"0x{b:02x}" for b in body_bytes) or "0"
    out.append("  { %s, 0x%02x, %du, (const uint8_t[]){ %s }, %du, (const char[]){ %s }, %du, %s }," % (
        cstr(v["name"]), v["type"], v["requestId"], arr, n, barr, len(body_bytes),
        cstr(v.get("bodyHex", ""))))
out.append("};")
out.append("")
out.append("static const c_vector_t k_invalid_vectors[] = {")
for v in data["invalid"]:
    arr, n, raw = c_bytes(v["frameHex"])
    out.append("  { %s, 0, 0, (const uint8_t[]){ %s }, %du, (const char[]){ 0 }, 0, %s }," % (
        cstr(v["name"]), arr, n, cstr(v["reason"])))
out.append("};")
out.append("#define K_VALID_COUNT (sizeof(k_valid_vectors)/sizeof(k_valid_vectors[0]))")
out.append("#define K_INVALID_COUNT (sizeof(k_invalid_vectors)/sizeof(k_invalid_vectors[0]))")

with open(os.path.join(here, "vectors_c.h"), "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(out) + "\n")
print("wrote vectors_c.h")
