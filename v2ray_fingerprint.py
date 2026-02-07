#!/usr/bin/env python3
import argparse
import datetime as dt
import json
import math
import socket
import threading
import uuid
import sys


HTTP_METHODS = [
    b"GET",
    b"POST",
    b"PUT",
    b"DELETE",
    b"OPTIONS",
    b"HEAD",
    b"CONNECT",
    b"TRACE",
    b"PATCH",
]


def now_iso():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    data_len = len(data)
    for c in counts:
        if c:
            p = c / data_len
            entropy -= p * math.log(p, 2)
    return round(entropy, 4)


def printable_ratio(data):
    if not data:
        return 0.0
    printable = 0
    for b in data:
        if b in (9, 10, 13):
            printable += 1
        elif 32 <= b <= 126:
            printable += 1
    return round(printable / len(data), 4)


def ascii_preview(data, limit=160):
    preview = data[:limit]
    out = []
    for b in preview:
        if 32 <= b <= 126:
            out.append(chr(b))
        elif b in (9, 10, 13):
            out.append(".")
        else:
            out.append(".")
    return "".join(out)


def to_hex(data, limit=160):
    return data[:limit].hex()


def is_printable_ascii_line(line):
    if not line:
        return False
    for b in line:
        if b in (9, 10, 13):
            return False
        if b < 32 or b > 126:
            return False
    return True


def is_grease_value(val):
    return (val & 0x0f0f) == 0x0a0a and (val >> 8) == (val & 0xff)


def parse_headers(lines):
    headers = {}
    for line in lines:
        if not line:
            break
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        key_s = key.decode("ascii", "replace").strip().lower()
        value_s = value.decode("ascii", "replace").strip()
        if key_s:
            headers[key_s] = value_s
    return headers


def parse_address(addr_type, data, pos, anomalies):
    if addr_type == 0x01:
        if len(data) < pos + 4:
            anomalies.append("addr_ipv4_truncated")
            return None, pos
        addr = ".".join(str(b) for b in data[pos:pos + 4])
        return addr, pos + 4
    if addr_type == 0x02:
        if len(data) < pos + 1:
            anomalies.append("addr_domain_len_truncated")
            return None, pos
        dlen = data[pos]
        pos += 1
        if len(data) < pos + dlen:
            anomalies.append("addr_domain_truncated")
            return None, pos
        domain = data[pos:pos + dlen].decode("ascii", "replace")
        return domain, pos + dlen
    if addr_type == 0x03:
        if len(data) < pos + 16:
            anomalies.append("addr_ipv6_truncated")
            return None, pos
        raw = data[pos:pos + 16]
        parts = [raw[i:i + 2].hex() for i in range(0, 16, 2)]
        addr = ":".join(parts)
        return addr, pos + 16
    anomalies.append(f"addr_type_unknown_{addr_type}")
    return None, pos


def detect_http2_preface(data):
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    if data.startswith(preface):
        return {
            "protocol": "http2",
            "transport": "h2c",
            "parameters": {"preface": True},
            "anomalies": [],
            "confidence": "high",
        }
    return None


def detect_http(data):
    if not any(data.startswith(m + b" ") for m in HTTP_METHODS):
        return None
    lines = data.split(b"\r\n")
    if not lines:
        return None
    request_line = lines[0].decode("ascii", "replace")
    parts = request_line.split()
    if len(parts) < 2:
        return None
    method = parts[0]
    path = parts[1] if len(parts) >= 2 else ""
    version = parts[2] if len(parts) >= 3 else ""
    headers = parse_headers(lines[1:])
    parameters = {
        "method": method,
        "path": path,
        "version": version,
        "host": headers.get("host"),
        "user_agent": headers.get("user-agent"),
        "upgrade": headers.get("upgrade"),
        "connection": headers.get("connection"),
        "sec_websocket_protocol": headers.get("sec-websocket-protocol"),
    }
    anomalies = []
    transport = "http"
    if headers.get("upgrade", "").lower() == "websocket":
        transport = "websocket"
        parameters["websocket_key"] = headers.get("sec-websocket-key")
        parameters["websocket_version"] = headers.get("sec-websocket-version")
    if len(path) > 2048:
        anomalies.append("path_length_unusual")
    return {
        "protocol": "http",
        "transport": transport,
        "parameters": parameters,
        "anomalies": anomalies,
        "confidence": "high",
    }


def parse_tls_client_hello(data, anomalies):
    if len(data) < 5:
        return None
    if data[0] != 0x16:
        return None
    record_version = int.from_bytes(data[1:3], "big")
    record_len = int.from_bytes(data[3:5], "big")
    if len(data) < 5 + record_len:
        anomalies.append("tls_record_truncated")
    pos = 5
    if len(data) < pos + 4:
        return {
            "record_version": record_version,
            "record_len": record_len,
        }
    hs_type = data[pos]
    hs_len = int.from_bytes(data[pos + 1:pos + 4], "big")
    pos += 4
    if hs_type != 0x01:
        return {
            "record_version": record_version,
            "record_len": record_len,
            "handshake_type": hs_type,
        }
    if len(data) < pos + 2 + 32 + 1:
        anomalies.append("tls_client_hello_truncated")
        return {
            "record_version": record_version,
            "record_len": record_len,
            "handshake_type": hs_type,
        }
    client_version = int.from_bytes(data[pos:pos + 2], "big")
    pos += 2
    pos += 32
    session_id_len = data[pos]
    pos += 1 + session_id_len
    if len(data) < pos + 2:
        anomalies.append("tls_cipher_suites_truncated")
        return {
            "record_version": record_version,
            "record_len": record_len,
            "handshake_type": hs_type,
            "client_version": client_version,
        }
    cs_len = int.from_bytes(data[pos:pos + 2], "big")
    pos += 2
    cipher_suites = []
    if len(data) < pos + cs_len:
        anomalies.append("tls_cipher_suites_truncated")
        cs_len = max(0, len(data) - pos)
    for i in range(0, cs_len, 2):
        if pos + i + 2 <= len(data):
            cipher_suites.append(int.from_bytes(data[pos + i:pos + i + 2], "big"))
    pos += cs_len
    if len(data) < pos + 1:
        anomalies.append("tls_compression_truncated")
        return {
            "record_version": record_version,
            "record_len": record_len,
            "handshake_type": hs_type,
            "client_version": client_version,
            "cipher_suites": cipher_suites,
        }
    comp_len = data[pos]
    pos += 1 + comp_len
    extensions = []
    sni = None
    alpn = []
    groups = []
    ec_points = []
    if len(data) >= pos + 2:
        ext_len = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        ext_end = min(len(data), pos + ext_len)
        while pos + 4 <= ext_end:
            etype = int.from_bytes(data[pos:pos + 2], "big")
            elen = int.from_bytes(data[pos + 2:pos + 4], "big")
            pos += 4
            edata = data[pos:pos + elen]
            pos += elen
            extensions.append(etype)
            if etype == 0x0000 and len(edata) >= 2:
                list_len = int.from_bytes(edata[0:2], "big")
                p = 2
                while p + 3 <= min(len(edata), 2 + list_len):
                    name_type = edata[p]
                    name_len = int.from_bytes(edata[p + 1:p + 3], "big")
                    p += 3
                    if p + name_len <= len(edata) and name_type == 0x00:
                        sni = edata[p:p + name_len].decode("ascii", "replace")
                    p += name_len
            elif etype == 0x0010 and len(edata) >= 2:
                list_len = int.from_bytes(edata[0:2], "big")
                p = 2
                while p < min(len(edata), 2 + list_len):
                    if p + 1 > len(edata):
                        break
                    alen = edata[p]
                    p += 1
                    if p + alen <= len(edata):
                        alpn.append(edata[p:p + alen].decode("ascii", "replace"))
                    p += alen
            elif etype == 0x000a and len(edata) >= 2:
                glen = int.from_bytes(edata[0:2], "big")
                p = 2
                while p + 2 <= min(len(edata), 2 + glen):
                    groups.append(int.from_bytes(edata[p:p + 2], "big"))
                    p += 2
            elif etype == 0x000b and len(edata) >= 1:
                plen = edata[0]
                p = 1
                while p < min(len(edata), 1 + plen):
                    ec_points.append(edata[p])
                    p += 1
    return {
        "record_version": record_version,
        "record_len": record_len,
        "handshake_type": hs_type,
        "handshake_len": hs_len,
        "client_version": client_version,
        "cipher_suites": cipher_suites,
        "extensions": extensions,
        "sni": sni,
        "alpn": alpn,
        "supported_groups": groups,
        "ec_point_formats": ec_points,
    }


def detect_tls(data):
    anomalies = []
    info = parse_tls_client_hello(data, anomalies)
    if not info:
        return None
    cipher_suites = info.get("cipher_suites", [])
    extensions = info.get("extensions", [])
    groups = info.get("supported_groups", [])
    ec_points = info.get("ec_point_formats", [])
    def filtered(values):
        return [v for v in values if not is_grease_value(v)]
    ja3 = None
    if "client_version" in info:
        ja3 = "{},{},{},{},{}".format(
            info.get("client_version", 0),
            "-".join(str(v) for v in filtered(cipher_suites)),
            "-".join(str(v) for v in filtered(extensions)),
            "-".join(str(v) for v in filtered(groups)),
            "-".join(str(v) for v in filtered(ec_points)),
        )
    parameters = {
        "record_version": info.get("record_version"),
        "client_version": info.get("client_version"),
        "sni": info.get("sni"),
        "alpn": info.get("alpn"),
        "cipher_suites_count": len(cipher_suites),
        "extensions": extensions,
        "ja3": ja3,
    }
    return {
        "protocol": "tls",
        "transport": "tls",
        "parameters": parameters,
        "anomalies": anomalies,
        "confidence": "medium",
    }


def detect_socks5(data):
    if len(data) < 2 or data[0] != 0x05:
        return None
    anomalies = []
    nmethods = data[1]
    if len(data) < 2 + nmethods:
        anomalies.append("socks5_methods_truncated")
        methods = list(data[2:])
    else:
        methods = list(data[2:2 + nmethods])
    method_names = {
        0x00: "no_auth",
        0x01: "gssapi",
        0x02: "username_password",
        0x03: "iana_assigned",
        0x80: "private",
        0xff: "no_acceptable_methods",
    }
    parsed = {
        "methods": [method_names.get(m, f"0x{m:02x}") for m in methods],
    }
    pos = 2 + nmethods
    if len(data) >= pos + 4 and data[pos] == 0x05:
        ver = data[pos]
        cmd = data[pos + 1]
        rsv = data[pos + 2]
        atyp = data[pos + 3]
        pos += 4
        addr, pos = parse_address(atyp, data, pos, anomalies)
        if len(data) >= pos + 2:
            port = int.from_bytes(data[pos:pos + 2], "big")
        else:
            port = None
            anomalies.append("socks5_port_truncated")
        parsed.update({
            "request_version": ver,
            "command": cmd,
            "address_type": atyp,
            "address": addr,
            "port": port,
        })
        if rsv != 0x00:
            anomalies.append("socks5_rsv_nonzero")
    return {
        "protocol": "socks5",
        "transport": "tcp",
        "parameters": parsed,
        "anomalies": anomalies,
        "confidence": "high",
    }


def detect_socks4(data):
    if len(data) < 9 or data[0] != 0x04:
        return None
    anomalies = []
    cmd = data[1]
    port = int.from_bytes(data[2:4], "big")
    ip_bytes = data[4:8]
    userid_end = data.find(b"\x00", 8)
    if userid_end == -1:
        anomalies.append("socks4_userid_truncated")
        userid_end = len(data)
    userid = data[8:userid_end].decode("ascii", "replace")
    host = ".".join(str(b) for b in ip_bytes)
    pos = userid_end + 1
    if ip_bytes[:3] == b"\x00\x00\x00" and ip_bytes[3] != 0x00 and pos < len(data):
        domain_end = data.find(b"\x00", pos)
        if domain_end != -1:
            host = data[pos:domain_end].decode("ascii", "replace")
        else:
            anomalies.append("socks4_domain_truncated")
    return {
        "protocol": "socks4",
        "transport": "tcp",
        "parameters": {
            "command": cmd,
            "port": port,
            "host": host,
            "userid": userid,
        },
        "anomalies": anomalies,
        "confidence": "high",
    }


def detect_trojan(data):
    line_end = data.find(b"\r\n")
    if line_end <= 0 or line_end > 80:
        return None
    line = data[:line_end]
    if not is_printable_ascii_line(line):
        return None
    if b" " in line or b":" in line:
        return None
    password = line.decode("ascii", "replace")
    rest = data[line_end + 2:]
    if len(rest) < 4:
        return None
    anomalies = []
    cmd = rest[0]
    atyp = rest[1]
    pos = 2
    addr, pos = parse_address(atyp, rest, pos, anomalies)
    if len(rest) >= pos + 2:
        port = int.from_bytes(rest[pos:pos + 2], "big")
        pos += 2
    else:
        port = None
        anomalies.append("trojan_port_truncated")
    if len(rest) >= pos + 2 and rest[pos:pos + 2] == b"\r\n":
        pos += 2
    return {
        "protocol": "trojan",
        "transport": "tcp",
        "parameters": {
            "password": password,
            "command": cmd,
            "address_type": atyp,
            "address": addr,
            "port": port,
        },
        "anomalies": anomalies,
        "confidence": "high",
    }


def detect_vless(data):
    if len(data) < 1 + 16 + 1 + 1 + 2 + 1:
        return None
    version = data[0]
    if version not in (0x00, 0x01):
        return None
    uuid_bytes = data[1:17]
    opt_len = data[17]
    if len(data) < 18 + opt_len + 1 + 2 + 1:
        return None
    anomalies = []
    opt_data = data[18:18 + opt_len]
    pos = 18 + opt_len
    cmd = data[pos]
    pos += 1
    port = int.from_bytes(data[pos:pos + 2], "big")
    pos += 2
    addr_type = data[pos]
    pos += 1
    addr, pos = parse_address(addr_type, data, pos, anomalies)
    if cmd not in (0x01, 0x02, 0x03):
        anomalies.append(f"vless_cmd_unknown_{cmd}")
    if opt_len > 32:
        anomalies.append("vless_opt_len_large")
    try:
        user_uuid = str(uuid.UUID(bytes=uuid_bytes))
    except ValueError:
        user_uuid = uuid_bytes.hex()
        anomalies.append("vless_uuid_invalid")
    return {
        "protocol": "vless",
        "transport": "tcp",
        "parameters": {
            "version": version,
            "uuid": user_uuid,
            "opt_len": opt_len,
            "opt_hex": opt_data.hex(),
            "command": cmd,
            "address_type": addr_type,
            "address": addr,
            "port": port,
        },
        "anomalies": anomalies,
        "confidence": "high",
    }


def detect_unknown(data):
    ent = shannon_entropy(data)
    pr = printable_ratio(data)
    possible = []
    if ent >= 7.2 and pr <= 0.2:
        possible = ["vmess", "shadowsocks", "obfuscated"]
    return {
        "protocol": "unknown",
        "transport": "tcp",
        "parameters": {
            "entropy": ent,
            "printable_ratio": pr,
            "possible_protocols": possible,
        },
        "anomalies": [],
        "confidence": "low",
    }


def analyze_payload(data):
    for detector in (
        detect_http2_preface,
        detect_http,
        detect_tls,
        detect_socks5,
        detect_socks4,
        detect_trojan,
        detect_vless,
    ):
        result = detector(data)
        if result:
            return result
    return detect_unknown(data)


def build_log_entry(data, addr, transport):
    detection = analyze_payload(data)
    entry = {
        "timestamp": now_iso(),
        "client": f"{addr[0]}:{addr[1]}",
        "transport": transport,
        "bytes_received": len(data),
        "entropy": shannon_entropy(data),
        "printable_ratio": printable_ratio(data),
        "sample_hex": to_hex(data),
        "sample_ascii": ascii_preview(data),
        "detection": detection,
    }
    return entry


def log_entry(entry, log_path, also_print=False):
    line = json.dumps(entry, ensure_ascii=True)
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    if also_print:
        print(line)


def read_initial_data(conn, max_bytes, timeout):
    conn.settimeout(timeout)
    chunks = []
    total = 0
    while total < max_bytes:
        try:
            chunk = conn.recv(max_bytes - total)
        except socket.timeout:
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total >= 64:
            break
    return b"".join(chunks)


def handle_tcp_client(conn, addr, config):
    try:
        data = read_initial_data(conn, config["max_bytes"], config["read_timeout"])
        if not data:
            return
        entry = build_log_entry(data, addr, "tcp")
        log_entry(entry, config["log_path"], config["print"])
    finally:
        try:
            conn.close()
        except Exception:
            pass


def tcp_server(host, port, config):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(200)
    print(f"[+] TCP listening on {host}:{port}")
    while True:
        conn, addr = sock.accept()
        t = threading.Thread(
            target=handle_tcp_client,
            args=(conn, addr, config),
            daemon=True,
        )
        t.start()


def udp_server(host, port, config):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[+] UDP listening on {host}:{port}")
    while True:
        data, addr = sock.recvfrom(config["max_bytes"])
        if not data:
            continue
        entry = build_log_entry(data, addr, "udp")
        log_entry(entry, config["log_path"], config["print"])


def main():
    parser = argparse.ArgumentParser(
        description="V2Ray protocol fingerprinting listener (best effort)."
    )
    parser.add_argument("--host", default="0.0.0.0", help="Bind host.")
    parser.add_argument("--port", type=int, required=True, help="Port to listen on.")
    parser.add_argument(
        "--log",
        default="v2ray_fingerprint.log",
        help="Path to JSONL log file.",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=4096,
        help="Max bytes to read per connection.",
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=3.0,
        help="Socket read timeout in seconds.",
    )
    parser.add_argument(
        "--udp",
        action="store_true",
        help="Also listen on UDP.",
    )
    parser.add_argument(
        "--print",
        action="store_true",
        help="Also print JSONL entries to stdout.",
    )
    args = parser.parse_args()

    config = {
        "log_path": args.log,
        "max_bytes": args.max_bytes,
        "read_timeout": args.read_timeout,
        "print": args.print,
    }

    threads = []
    tcp_thread = threading.Thread(
        target=tcp_server, args=(args.host, args.port, config), daemon=True
    )
    threads.append(tcp_thread)
    tcp_thread.start()

    if args.udp:
        udp_thread = threading.Thread(
            target=udp_server, args=(args.host, args.port, config), daemon=True
        )
        threads.append(udp_thread)
        udp_thread.start()

    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\n[!] Shutting down.")
        sys.exit(0)


if __name__ == "__main__":
    main()
