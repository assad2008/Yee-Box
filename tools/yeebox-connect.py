#!/usr/bin/env python3
"""YeeBox TCP access connector.

Usage:
  yeebox-connect https://<prefix>.link.pubapp.dev [127.0.0.1:2222]

Listens only on a loopback local port and converts each local TCP connection
into an encrypted WebSocket stream to the rule's HTTPS address (/_yb/tcp).
The device token is never used here; the rule's target is fixed on the ESP32.

Binary frame protocol (first payload byte):
  0x01 + data   stream data
  0x02          half-close (FIN) in that direction
  0x03          reset/abort
"""
import base64
import os
import socket
import ssl
import struct
import sys
import threading
import urllib.parse

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
BUF = 8192


def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("eof")
        out.extend(chunk)
    return bytes(out)


def ws_send(sock, opcode, payload):
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n <= 0xFFFF:
        header.append(0x80 | 126)
        header += struct.pack("!H", n)
    else:
        header.append(0x80 | 127)
        header += struct.pack("!Q", n)
    mask = os.urandom(4)
    header += mask
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def ws_read_frame(sock):
    hdr = recv_exact(sock, 2)
    fin = hdr[0] & 0x80
    opcode = hdr[0] & 0x0F
    masked = hdr[1] & 0x80
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(sock, 8))[0]
    if length > 1 << 20:
        raise ConnectionError("frame too large")
    mask = recv_exact(sock, 4) if masked else None
    payload = recv_exact(sock, length) if length else b""
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    if not fin:
        parts = [payload]
        while not fin:
            hdr = recv_exact(sock, 2)
            fin = hdr[0] & 0x80
            opcode2 = hdr[0] & 0x0F
            if opcode2 != 0:
                raise ConnectionError("bad continuation")
            masked = hdr[1] & 0x80
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", recv_exact(sock, 2))[0]
            elif length == 127:
                length = struct.unpack("!Q", recv_exact(sock, 8))[0]
            mask = recv_exact(sock, 4) if masked else None
            part = recv_exact(sock, length) if length else b""
            if mask:
                part = bytes(b ^ mask[i % 4] for i, b in enumerate(part))
            parts.append(part)
        payload = b"".join(parts)
    return opcode, payload


def open_ws(host, port=443, path="/_yb/tcp", timeout=20):
    raw = socket.create_connection((host, port), timeout=timeout)
    ctx = ssl.create_default_context()
    sock = ctx.wrap_socket(raw, server_hostname=host)
    sock.settimeout(None)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(req.encode("ascii"))
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("handshake eof")
        data += chunk
        if len(data) > 16384:
            raise ConnectionError("handshake too large")
    head, rest = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    if " 101 " not in (" " + lines[0] + " "):
        raise ConnectionError("upgrade rejected: " + lines[0])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    import hashlib
    expect = base64.b64encode(hashlib.sha1((key + GUID).encode("ascii")).digest()).decode("ascii")
    if headers.get("sec-websocket-accept") != expect:
        raise ConnectionError("bad websocket accept")
    # The device target may send its banner immediately, so the first
    # WebSocket frame can arrive in the same TCP read as the 101 response.
    return sock, rest


class WSReader:
    def __init__(self, sock, initial=b""):
        self.sock = sock
        self.buf = bytearray(initial or b"")

    def recv_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("eof")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read(self):
        hdr = self.recv_exact(2)
        fin = hdr[0] & 0x80
        opcode = hdr[0] & 0x0F
        masked = hdr[1] & 0x80
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self.recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self.recv_exact(8))[0]
        if length > 1 << 20:
            raise ConnectionError("frame too large")
        mask = self.recv_exact(4) if masked else None
        payload = self.recv_exact(length) if length else b""
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        if not fin:
            parts = [payload]
            while not fin:
                h2 = self.recv_exact(2)
                fin = h2[0] & 0x80
                if (h2[0] & 0x0F) != 0:
                    raise ConnectionError("bad continuation")
                masked = h2[1] & 0x80
                length = h2[1] & 0x7F
                if length == 126:
                    length = struct.unpack("!H", self.recv_exact(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", self.recv_exact(8))[0]
                mask = self.recv_exact(4) if masked else None
                part = self.recv_exact(length) if length else b""
                if mask:
                    part = bytes(b ^ mask[i % 4] for i, b in enumerate(part))
                parts.append(part)
            payload = b"".join(parts)
        return opcode, payload


def ws_send_server_frame(sock, opcode, payload):
    # Client frames must be masked per RFC 6455.
    ws_send(sock, opcode, payload)


def bridge(local, remote_host, remote_port, remote_path):
    try:
        ws, initial = open_ws(remote_host, remote_port, remote_path)
    except Exception as exc:
        print(f"connect failed: {exc}", file=sys.stderr)
        local.close()
        return
    ws_lock = threading.Lock()
    reader = WSReader(ws, initial)
    done = threading.Event()

    def close_all():
        if done.is_set():
            return
        done.set()
        try:
            local.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            local.close()
        except OSError:
            pass
        try:
            ws.close()
        except OSError:
            pass

    def ws_to_local():
        try:
            while not done.is_set():
                opcode, payload = reader.read()
                if opcode == 0x2:  # binary
                    if not payload:
                        continue
                    cmd = payload[0]
                    if cmd == 1 and len(payload) > 1:
                        local.sendall(payload[1:])
                    elif cmd == 2:
                        try:
                            local.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                    elif cmd == 3:
                        break
                elif opcode == 0x8:
                    break
                elif opcode == 0x9:
                    with ws_lock:
                        ws_send(ws, 0xA, payload)
                elif opcode == 0xA:
                    pass
        except Exception:
            pass
        finally:
            close_all()

    t = threading.Thread(target=ws_to_local, daemon=True)
    t.start()
    try:
        while not done.is_set():
            data = local.recv(BUF)
            if not data:
                with ws_lock:
                    ws_send(ws, 0x2, b"\x02")
                break
            with ws_lock:
                ws_send(ws, 0x2, b"\x01" + data)
    except Exception:
        try:
            with ws_lock:
                ws_send(ws, 0x2, b"\x03")
        except Exception:
            pass
    finally:
        # Keep ws_to_local running until the server finishes its direction
        # (FIN/close) or cancels, so active half-close transfers are never
        # truncated by a fixed timer.
        while t.is_alive() and not done.is_set():
            t.join(timeout=0.5)
        close_all()


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 2 if len(argv) < 2 else 0
    url = argv[1]
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        print("URL must be https://<host>", file=sys.stderr)
        return 2
    host = parsed.hostname.lower()
    port = parsed.port or 443
    path = parsed.path or "/"
    if path != "/_yb/tcp":
        path = "/_yb/tcp"
    local_spec = argv[2] if len(argv) > 2 else "127.0.0.1:2222"
    lhost, lport = "127.0.0.1", 2222
    if local_spec.startswith("127.0.0.1:") or local_spec.startswith("localhost:"):
        lhost, p = local_spec.rsplit(":", 1)
        lport = int(p)
        lhost = "127.0.0.1"
    else:
        try:
            lport = int(local_spec)
        except ValueError:
            print("local target must be an integer port or 127.0.0.1:PORT", file=sys.stderr)
            return 2
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lhost, lport))
    srv.listen(16)
    print(f"listening on {lhost}:{lport} -> https://{host}{path}")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=bridge, args=(conn, host, port, path), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
