# V2Ray Protocol Fingerprinting Listener

This tool listens on a given port and tries to identify which V2Ray-related
protocol or transport a client is using by inspecting the initial bytes of
each connection. It logs parsed parameters and any non-standard or suspicious
fields as anomalies.

## Features

- Detects and parses:
  - VLESS (clear-text header)
  - Trojan (password + request header)
  - SOCKS4 / SOCKS5
  - HTTP proxy / WebSocket handshake
  - HTTP/2 prior-knowledge preface (h2c)
  - TLS ClientHello (SNI, ALPN, JA3)
- Logs all detections to JSONL with entropy and printable ratio.
- Flags non-standard values in an `anomalies` list.
- Optional UDP listener.

## Usage

```bash
python3 v2ray_fingerprint.py --port 12345 --print
```

Also listen on UDP:

```bash
python3 v2ray_fingerprint.py --port 12345 --udp --print
```

Log file defaults to `v2ray_fingerprint.log`, or use:

```bash
python3 v2ray_fingerprint.py --port 12345 --log /tmp/v2ray.jsonl
```

## Log Format

Each line is a JSON object with fields like:

- `timestamp`
- `client`
- `transport`
- `bytes_received`
- `entropy`
- `printable_ratio`
- `sample_hex`, `sample_ascii`
- `detection` (protocol, transport, parameters, anomalies, confidence)

## Limitations

This is best-effort fingerprinting. Many V2Ray protocols are encrypted or
obfuscated (VMess, Shadowsocks, REALITY, TLS-based transports). Without the
shared keys, parameters cannot be fully decoded, so the tool reports them as
unknown/encrypted and relies on heuristics such as entropy, TLS SNI, and ALPN.

Use this tool only on systems you own or have explicit permission to test.
