"""Offline WSS fixture for real_connection.rs. Requires openssl and websockets 11."""
import asyncio
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
from websockets.legacy.client import connect
from websockets.legacy.server import serve
from websockets.exceptions import ConnectionClosed


async def run(proxy_port, server_port, directory):
    cert, key = [str(Path(directory) / name) for name in ("cert.pem", "key.pem")]
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509",
                    "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=fixture.test",
                    "-addext", "subjectAltName=DNS:fixture.test"], check=True,
                   stderr=subprocess.DEVNULL, timeout=10)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client = ssl.create_default_context(cafile=cert)

    async def echo(ws):
        async for message in ws:
            if message == "interrupt":
                await ws.close(code=1012)
                return
            await ws.send(message)

    async with serve(echo, "127.0.0.1", server_port, ssl=server):
        for attempt in range(2):
            # An unroutable test address must traverse the controlled VLESS
            # remote, whose only destination is the loopback fixture.
            with socket.create_connection(("127.0.0.1", proxy_port), 4) as sock:
                sock.sendall(b"CONNECT 198.51.100.22:4443 HTTP/1.1\r\nHost: 198.51.100.22:4443\r\n\r\n")
                response = sock.makefile("rb")
                assert response.readline().split()[1] == b"200"
                while response.readline() not in (b"\r\n", b""):
                    pass
                response.close()
                sock.setblocking(False)
                async with connect("wss://fixture.test/echo", sock=sock, ssl=client,
                                   server_hostname="fixture.test", open_timeout=4) as ws:
                    # The WebSocket client validates 101 and the handshake.
                    for n in range(3):
                        text = f"message-{attempt}-{n}"
                        await ws.send(text)
                        assert await asyncio.wait_for(ws.recv(), 3) == text
                        await asyncio.wait_for(await ws.ping(text.encode()), 3)
                        await asyncio.sleep(0.2)
                    if attempt == 0:
                        await ws.send("interrupt")
                        try:
                            await asyncio.wait_for(ws.recv(), 3)
                            raise AssertionError("expected server close")
                        except ConnectionClosed as closed:
                            assert closed.code == 1012
    print("WSS OK: 2 upgrades, 6 echoes, 6 pongs, 1012 and reconnect")


with tempfile.TemporaryDirectory() as temp:
    asyncio.run(asyncio.wait_for(run(int(sys.argv[1]), int(sys.argv[2]), temp), 25))
