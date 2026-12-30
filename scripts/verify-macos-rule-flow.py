"""Opt-in real traffic test. Disconnect other proxies/TUN before system or tun.
Run from repo root: python3 scripts/verify-macos-rule-flow.py manual en0
The third (system only) argument is an unused local proxy port.
"""

import concurrent.futures
import os
from pathlib import Path
import plistlib
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import uuid

MAIN = "Sp.app/Contents/MacOS/SpMain"
CHILD = "Sp.app/Contents/Helpers/Child.app/Contents/MacOS/SpChild"
CASES = [
    (MAIN, "example.org", "proxy"),
    (MAIN, "example.com", "direct"),
    (CHILD, "example.org", "direct"),
    (CHILD, "www.example.com", "proxy"),
    ("other/SpMain", "example.org", "direct"),
    ("SpMixed", "example.org", "proxy"),
    ("other/SpMixed", "example.org", "direct"),
    ("SpReverse", "example.com", "direct"),
    ("SpSuffix", "www.example.org", "direct"),
    ("SpBase", "www.example.org", "proxy"),
    ("SpName", "www.example.org", "proxy"),
    ("SpBase", "www.example.com", "direct"),
    ("SpName", "www.example.com", "direct"),
    ("SpBase", "example.org", "direct"),
    ("SpPath", "example.org", "proxy"),
    ("other/SpPath", "example.org", "direct"),
    ("SpOther", "example.org", "proxy"),
    ("SpName", "example.com", "direct"),
    ("other/SpName", "example.com", "direct"),
    ("SpBase", "example.com", "proxy"),
    ("SpWildP", "example.org", "proxy"),
    ("SpWildP", "example.net", "proxy"),
    ("SpWildD", "example.com", "direct"),
    ("SpWildD", "example.net", "direct"),
    ("SpWildP", "example.com", "direct"),
    ("SpWildD", "example.org", "proxy"),
    ("SpBase", "www.example.net", "direct"),
    ("SpName", "example.net", "proxy"),
]


def physical(ip, port):
    sock = socket.socket()
    sock.settimeout(7)
    sock.setsockopt(
        socket.IPPROTO_IP, 25, socket.if_nametoindex(interface)
    )  # Darwin IP_BOUND_IF
    sock.connect((ip, port))
    return sock


class Node(socketserver.StreamRequestHandler):
    timeout = 9

    def handle(self):
        if self.client_address[0] != address:
            return
        read = self.rfile.read
        if read(1) != b"\x05" or 0 not in read(read(1)[0]):
            return
        self.wfile.write(b"\x05\x00")
        if read(3) != b"\x05\x01\x00":
            return
        kind = read(1)
        if kind == b"\x01":
            dest = socket.inet_ntoa(read(4))
        elif kind == b"\x03":
            dest = read(read(1)[0]).decode()
        elif kind == b"\x04":
            dest = socket.inet_ntop(socket.AF_INET6, read(16))
        else:
            return
        port = int.from_bytes(read(2), "big")
        self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
        if dest == doh and port == 443:
            with physical(dest, port) as upstream:
                while True:
                    ready, _, _ = select.select([upstream, self.connection], [], [], 8)
                    if not ready:
                        return
                    for source in ready:
                        block = source.recv(65536)
                        if not block:
                            return
                        (self.connection if source is upstream else upstream).sendall(
                            block
                        )
        if port != 80:
            return
        line = self.rfile.readline(4096)
        host = ""
        for _ in range(80):
            header = self.rfile.readline(4096)
            if header in (b"", b"\r\n"):
                break
            if header.lower().startswith(b"host:"):
                host = header.split()[1].decode().split(":")[0]
        if dest == "198.51.100.20" and line.startswith(b"GET /health "):
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        elif host in ips and line.startswith(b"GET /?matrix=" + nonce.encode()):
            with physical(ips[host], 80) as upstream:
                upstream.sendall(
                    f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                )
                response = upstream.makefile("rb")
                status = response.readline()
                self.wfile.write(status + b"X-Route-Test: proxy\r\n")
                shutil.copyfileobj(response, self.wfile)


def probe(case):
    name, host, wanted = case
    url = f"http://{host}/?matrix={nonce}"
    try:
        result = subprocess.run(
            [root / name, mode, str(port), url], capture_output=True, timeout=11
        )
        actual = result.stdout.decode().strip() or f"exit {result.returncode}"
    except subprocess.TimeoutExpired:
        actual = "timeout"
    print(
        mode,
        name,
        host,
        wanted,
        actual,
        "PASS" if wanted == actual else "FAIL",
        flush=True,
    )
    return actual == wanted


if __name__ == "__main__":
    mode, interface = sys.argv[1:3]
    assert mode in ("manual", "system", "tun") and sys.platform == "darwin"
    address = subprocess.check_output(
        ["ipconfig", "getifaddr", interface], text=True
    ).strip()
    doh = os.environ.get("SINGPORT_MATRIX_DOH", "223.5.5.5")
    nonce = uuid.uuid4().hex
    ips = {h: socket.gethostbyname(h) for _, h, _ in CASES}
    with (
        tempfile.TemporaryDirectory() as tmp,
        socketserver.ThreadingTCPServer((address, 0), Node) as server,
    ):
        root = Path(tmp).resolve()
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        client = root / "native"
        subprocess.run(
            ["swiftc", "scripts/macos-rule-client.swift", "-o", client], check=True
        )
        (root / "other").mkdir()
        for binary in [root / MAIN, root / CHILD]:
            binary.parent.mkdir(parents=True)
            (binary.parent.parent / "Info.plist").write_bytes(
                plistlib.dumps({"CFBundleExecutable": binary.name})
            )
        for name in {case[0] for case in CASES}:
            shutil.copy(client, root / name)
        env = dict(
            os.environ,
            SINGPORT_MATRIX_DOH=doh,
            SINGPORT_MATRIX_MODE=mode,
            SINGPORT_MATRIX_DIR=str(root),
            SINGPORT_MATRIX_NODE=f"{address}:{server.server_address[1]}",
            SINGPORT_MATRIX_PORT=sys.argv[3] if mode == "system" else "0",
        )
        proc = subprocess.Popen(
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "singport-app",
                "--test",
                "macos_rule_flow",
                "--",
                "--ignored",
                "--nocapture",
            ],
            env=env,
        )
        try:
            while not (root / "ready").exists():
                if proc.poll() is not None:
                    raise RuntimeError("session did not start")
                time.sleep(0.1)
            port = int((root / "ready").read_text())
            if mode == "system":
                config = subprocess.check_output(["scutil", "--proxy"], text=True)
                assert f"HTTPPort : {port}" in config and "HTTPEnable : 1" in config
            elif mode == "tun":
                route = subprocess.check_output(
                    ["route", "-n", "get", ips["example.com"]], text=True
                )
                assert "interface: utun" in route
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(probe, CASES))
        finally:
            (root / "stop").touch()
            if proc.wait(timeout=45) != 0:
                raise RuntimeError("session or restoration failed")
        print(mode, sum(results), "/", len(results))
        sys.exit(int(not all(results)))
