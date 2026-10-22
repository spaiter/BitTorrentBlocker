#!/usr/bin/env python3
"""Minimal BitTorrent HTTP tracker for the isolated capture lab.

Exists so the two clients in the lab can find each other without DHT, PEX,
LSD or any contact with a public tracker. It serves exactly one purpose and
deliberately has no features: no stats, no scrape, no persistence, no
multi-torrent bookkeeping beyond a dict in memory.

It is part of the reproducible fixture generator; see gen-own-captures.sh.
"""

import socket
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_to_bytes, urlparse

# info_hash -> {peer_id: (ip, port)}
SWARMS: dict[bytes, dict[bytes, tuple[str, int]]] = {}


def bencode(value) -> bytes:
    if isinstance(value, int):
        return b"i%de" % value
    if isinstance(value, bytes):
        return b"%d:%s" % (len(value), value)
    if isinstance(value, str):
        return bencode(value.encode())
    if isinstance(value, list):
        return b"l" + b"".join(bencode(v) for v in value) + b"e"
    if isinstance(value, dict):
        out = b"d"
        for key in sorted(value):
            out += bencode(key) + bencode(value[key])
        return out + b"e"
    raise TypeError(type(value))


def compact_peers(peers: dict[bytes, tuple[str, int]], exclude: bytes) -> bytes:
    out = b""
    for peer_id, (ip, port) in peers.items():
        if peer_id == exclude:
            continue
        out += socket.inet_aton(ip) + struct.pack(">H", port)
    return out


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the lab output readable
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/announce"):
            self.send_error(404)
            return

        # info_hash and peer_id are raw bytes, so they must not go through
        # the str-based parse_qs path or they get mangled by UTF-8 decoding.
        raw = {}
        for pair in parsed.query.split("&"):
            if "=" not in pair:
                continue
            key, _, val = pair.partition("=")
            raw.setdefault(key, unquote_to_bytes(val))
        text = parse_qs(parsed.query)

        info_hash = raw.get(b"info_hash") or raw.get("info_hash")
        peer_id = raw.get(b"peer_id") or raw.get("peer_id")
        if not info_hash or not peer_id:
            self.send_error(400)
            return

        try:
            port = int(text.get("port", ["0"])[0])
        except ValueError:
            port = 0
        event = text.get("event", [""])[0]
        ip = self.client_address[0]

        swarm = SWARMS.setdefault(info_hash, {})
        if event == "stopped":
            swarm.pop(peer_id, None)
        elif port:
            swarm[peer_id] = (ip, port)

        body = bencode(
            {
                b"interval": 30,
                b"min interval": 10,
                b"complete": 1,
                b"incomplete": max(0, len(swarm) - 1),
                b"peers": compact_peers(swarm, exclude=peer_id),
            }
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    import sys

    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 6969
    HTTPServer((host, port), Handler).serve_forever()
