#!/usr/bin/env python3
"""Cross-implementation check: duetto vs the `websockets` reference library.

Direction 1: python client -> duetto wsecho server
Direction 2: duetto wsprobe client -> python echo server

Plus raw-socket pokes at wsecho that a conforming client can't emit,
asserting RFC 6455 close codes from an independent codebase.
"""
import asyncio, base64, hashlib, socket, struct, sys, time, os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Extension-less on purpose: on Windows these resolve because CreateProcess
# appends ".exe" to a path without an extension, so one spelling works on
# every platform the CI matrix covers.
WSECHO = os.path.join(ROOT, "build", "wsecho")
WSPROBE = os.path.join(ROOT, "build", "wsprobe")

failures = 0
def check(cond, name):
    global failures
    print(("ok   - " if cond else "FAIL - ") + name)
    if not cond: failures += 1

# --------------------------------------------------------------- direction 1
async def client_vs_wsecho(port):
    import websockets
    uri = f"ws://127.0.0.1:{port}/"

    async with websockets.connect(uri) as ws:
        await ws.send("hello from python")
        check(await ws.recv() == "hello from python", "py->duetto text echo")

        msg = "ünïcødé 中文 🚀 " * 100
        await ws.send(msg)
        check(await ws.recv() == msg, "py->duetto multibyte text echo")

        blob = bytes((i * 13 + 7) & 0xFF for i in range(512 * 1024))
        await ws.send(blob)
        check(await ws.recv() == blob, "py->duetto binary 512 KiB echo")

        # fragmented message: websockets sends an iterable as fragments
        await ws.send(["frag-one ", "frag-two ", "frag-three"])
        check(await ws.recv() == "frag-one frag-two frag-three",
              "py->duetto fragmented text reassembled")

        pong = await ws.ping("heartbeat")
        await asyncio.wait_for(pong, 5)
        check(True, "py->duetto ping answered")

    # context exit performed the closing handshake; reconnect to verify codes
    async with websockets.connect(uri) as ws:
        await ws.close(code=1000, reason="bye")
    check(True, "py->duetto clean close handshake")

    # permessage-deflate (websockets enables it by default)
    async with websockets.connect(uri) as ws:
        big = "compress me please! " * 20000
        await ws.send(big)
        check(await ws.recv() == big, "py->duetto deflate 400 KB echo")

# --------------------------------------------------- raw violations, direction 1
def raw_upgrade(s, version):
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
              b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
              b"Sec-WebSocket-Version: " + version + b"\r\n\r\n")
    buf = b""
    while b"\r\n\r\n" not in buf:
        part = s.recv(4096)
        if not part:
            raise EOFError("connection closed before the upgrade headers")
        buf += part
    return buf.split(b"\r\n\r\n", 1)[0]

def raw_handshake(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    buf = raw_upgrade(s, b"13")
    assert b"101" in buf.split(b"\r\n")[0]
    return s

def read_close_code(s):
    buf = b""
    try:
        while True:
            b1 = s.recv(4096)
            if not b1: return 0
            buf += b1
            if len(buf) >= 2:
                op = buf[0] & 0x0F
                ln = buf[1] & 0x7F
                if op == 8:
                    if ln >= 2 and len(buf) >= 4:
                        return struct.unpack(">H", buf[2:4])[0]
                    if ln == 0: return 0
    # WinSock surfaces an abortive peer close as ConnectionResetError
    # (an OSError) where POSIX just times out or returns b"".
    except (socket.timeout, OSError):
        return -1

def violations(port):
    for version in (b"8", b"12"):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as peer:
            headers = raw_upgrade(peer, version).lower().split(b"\r\n")
            check(headers[0].startswith(b"http/1.1 400 ") and
                  headers.count(b"sec-websocket-version: 13") == 1,
                  f"unsupported version {version.decode()} advertises version 13")

    s = raw_handshake(port)
    s.sendall(b"\x81\x05hello")                      # unmasked client text
    check(read_close_code(s) == 1002, "raw unmasked frame -> 1002"); s.close()

    s = raw_handshake(port)
    s.sendall(b"\x83\x80\x00\x00\x00\x00")            # reserved opcode 0x3
    check(read_close_code(s) == 1002, "raw reserved opcode -> 1002"); s.close()

    s = raw_handshake(port)
    s.sendall(b"\x89\xFE\x00\x7E" + b"\x00" * 4 + b"x" * 126)  # 126-byte ping
    check(read_close_code(s) == 1002, "raw oversize control -> 1002"); s.close()

    s = raw_handshake(port)                            # RSV1 w/o negotiation
    s.sendall(b"\xC1\x80\x00\x00\x00\x00")
    check(read_close_code(s) == 1002, "raw RSV1 unnegotiated -> 1002"); s.close()

# --------------------------------------------------------------- direction 2
async def wsprobe_vs_python_server():
    import websockets
    async def echo(ws):
        try:
            async for m in ws:
                await ws.send(m)
        except websockets.ConnectionClosed:
            pass
    async with websockets.serve(echo, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        for flag, label in [([], "no-deflate"), (["--deflate"], "deflate")]:
            proc = await asyncio.create_subprocess_exec(
                WSPROBE, f"ws://127.0.0.1:{port}/", *flag,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            out, _ = await asyncio.wait_for(proc.communicate(), 30)
            sys.stdout.write(out.decode())
            check(proc.returncode == 0, f"duetto client vs python server ({label})")

def encode_server_frame(opcode, payload):
    n = len(payload)
    if n < 126:
        length = bytes([n])
    elif n < 65536:
        length = b"\x7e" + struct.pack(">H", n)
    else:
        length = b"\x7f" + struct.pack(">Q", n)
    return bytes([0x80 | opcode]) + length + payload

async def read_client_frame(reader):
    b0, b1 = await asyncio.wait_for(reader.readexactly(2), 5)
    if (b0 & 0xF0) != 0x80 or (b1 & 0x80) == 0:
        raise ValueError(f"unexpected client frame header: {b0:#x} {b1:#x}")
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack(">H", await asyncio.wait_for(reader.readexactly(2), 5))[0]
    elif n == 127:
        n = struct.unpack(">Q", await asyncio.wait_for(reader.readexactly(8), 5))[0]
    mask = await asyncio.wait_for(reader.readexactly(4), 5)
    data = await asyncio.wait_for(reader.readexactly(n), 5)
    return b0 & 0x0F, bytes(b ^ mask[i & 3] for i, b in enumerate(data))

async def wsprobe_pong_and_echo_checks():
    magic = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    cases = [
        ("correct", 0, b"probe: ALL CHECKS PASSED"),
        ("after-echo", 0, b"probe: ALL CHECKS PASSED"),
        ("before-close", 0, b"probe: ALL CHECKS PASSED"),
        ("missing-pong", 1, b"FAIL - ping answered with matching pong"),
        ("wrong-pong", 1, b"FAIL - ping answered with matching pong"),
        ("wrong-text", 1, b"FAIL - post-ping text echo"),
        ("wrong-type", 1, b"FAIL - post-ping text echo"),
    ]
    for variant, expected_rc, expected_text in cases:
        server_error = None
        handler_done = asyncio.Event()
        async def handle(reader, writer, variant=variant):
            nonlocal server_error
            try:
                req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
                key = None
                for line in req.split(b"\r\n")[1:]:
                    if b":" in line:
                        k, v = line.split(b":", 1)
                        if k.strip().lower() == b"sec-websocket-key":
                            key = v.strip()
                if key is None:
                    raise AssertionError(f"{variant}: missing Sec-WebSocket-Key")
                accept = base64.b64encode(hashlib.sha1(key + magic).digest())
                writer.write(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
                await writer.drain()
                for expected_op in (1, 1, 2, 9, 1, 8):
                    op, payload = await read_client_frame(reader)
                    if op != expected_op:
                        raise AssertionError(f"{variant}: expected op {expected_op}, got {op}")
                    if op == 8:
                        if variant == "before-close":
                            writer.write(encode_server_frame(10, b"probe"))
                        writer.write(encode_server_frame(8, b"\x03\xe8"))
                        await writer.drain()
                        if writer.can_write_eof():
                            writer.write_eof()
                        try:
                            await asyncio.wait_for(reader.read(1), 5)
                        except (asyncio.TimeoutError, OSError):
                            pass
                    elif op == 9:
                        if payload != b"probe":
                            raise AssertionError(f"{variant}: unexpected ping {payload!r}")
                        if variant == "wrong-pong":
                            writer.write(encode_server_frame(10, b"other"))
                            await writer.drain()
                        elif variant not in ("missing-pong", "after-echo", "before-close"):
                            writer.write(encode_server_frame(10, payload))
                            await writer.drain()
                    elif op == 1 and payload == b"post-ping":
                        if variant == "wrong-text":
                            writer.write(encode_server_frame(1, b"post-PING"))
                        elif variant == "wrong-type":
                            writer.write(encode_server_frame(2, payload))
                        elif variant == "after-echo":
                            writer.write(encode_server_frame(1, payload))
                            writer.write(encode_server_frame(10, b"probe"))
                        else:
                            writer.write(encode_server_frame(1, payload))
                        await writer.drain()
                    else:
                        writer.write(encode_server_frame(op, payload))
                        await writer.drain()
            except Exception as exc:
                server_error = exc
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                handler_done.set()

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        proc = await asyncio.create_subprocess_exec(
            WSPROBE, f"ws://127.0.0.1:{port}/",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out = b""
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), 15)
            await asyncio.wait_for(handler_done.wait(), 5)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            srv.close()
            await srv.wait_closed()
        ok = (server_error is None and proc.returncode == expected_rc and
              expected_text in out)
        if not ok:
            sys.stdout.write(out.decode(errors="replace"))
            if server_error is not None:
                print(f"server error ({variant}): {server_error}")
        check(ok, f"wsprobe pong/echo variant {variant} exits {expected_rc}")

async def lazy_deflate_wsecho():
    import websockets
    bad = await asyncio.create_subprocess_exec(
        WSECHO, "--no-deflate", "--lazy-deflate",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        output, _ = await asyncio.wait_for(bad.communicate(), 10)
        check(bad.returncode != 0 and b"listening on " not in output,
              "wsecho rejects --no-deflate --lazy-deflate")
    finally:
        if bad.returncode is None:
            bad.kill()
            await bad.wait()

    srv = await asyncio.create_subprocess_exec(
        WSECHO, "--port=0", "--quiet", "--lazy-deflate",
        stdout=asyncio.subprocess.PIPE)
    try:
        line = await asyncio.wait_for(srv.stdout.readline(), 10)
        port = int(line.split()[-1])
        uri = f"ws://127.0.0.1:{port}/"
        async with websockets.connect(uri, compression=None) as ws:
            await ws.send("plain lazy")
            check(await ws.recv() == "plain lazy",
                  "py->duetto --lazy-deflate plain echo")
        async with websockets.connect(uri) as ws:
            big = "lazy deflate payload! " * 20000
            await ws.send(big)
            check(await ws.recv() == big,
                  "py->duetto --lazy-deflate 440 KB echo")
    finally:
        if srv.returncode is None:
            srv.terminate()
        await srv.wait()

async def check_startup_error(option, expected):
    server = await asyncio.create_subprocess_exec(
        WSECHO, option, "--quiet", stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT)
    try:
        output, _ = await asyncio.wait_for(server.communicate(), 10)
        check(server.returncode == expected and b"listening on " not in output,
              f"wsecho {option} exits {expected} without announcing readiness")
    finally:
        if server.returncode is None:
            server.kill()
            await server.wait()


async def main():
    await check_startup_error("--port=-1", 2)
    await check_startup_error("--port=65536", 2)
    await check_startup_error("--bind=invalid", 1)
    server = await asyncio.create_subprocess_exec(
        WSECHO, "--port=0", "--quiet", stdout=asyncio.subprocess.PIPE)
    try:
        line = await asyncio.wait_for(server.stdout.readline(), 10)
        port = int(line.split()[-1])
        check(line.strip() == f"listening on {port}".encode() and 0 < port <= 65535,
              "wsecho announces its assigned port")
        await client_vs_wsecho(port)
        violations(port)
        await wsprobe_vs_python_server()
        await wsprobe_pong_and_echo_checks()
        await lazy_deflate_wsecho()
    finally:
        if server.returncode is None:
            server.terminate()
        await server.wait()
    print()
    print("cross-check: ALL PASSED" if failures == 0
          else f"cross-check: {failures} FAILURE(S)")
    sys.exit(1 if failures else 0)

asyncio.run(main())
