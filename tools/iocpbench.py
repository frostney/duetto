#!/usr/bin/env python3
"""Measure server resident memory at N idle connections (Linux & Windows IOCP).

Opens N concurrent RFC 6455 loopback connections using pure Python 3 stdlib
asyncio (ProactorEventLoop/IOCP on Windows, epoll on Linux), verifies every
HTTP 101 + Sec-WebSocket-Accept header, measures server memory at idle,
activates 100 / 1,000 / N connections with byte-verified echoes, and measures
memory again after an idle settle window.

Designed to compare Windows IOCP with and without its slab pool, and to
measure Linux 10,000 idle connection RSS under the same protocol checks.
"""

import argparse
import asyncio
import base64
import ctypes
import hashlib
import json
import math
import os
import platform
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import time
from pathlib import Path

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def query_process_memory(pid):
    """Return process memory metrics in KiB plus open handle/fd count."""
    if sys.platform == "win32":
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        PROCESS_VM_READ = 0x0010
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetProcessHandleCount.restype = wintypes.BOOL
        kernel32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
            wintypes.DWORD,
        ]
        kernel32.K32GetProcessMemoryInfo.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid
        )
        if not handle:
            raise OSError(ctypes.get_last_error(), "OpenProcess failed")
        try:
            counters = PROCESS_MEMORY_COUNTERS_EX()
            counters.cb = ctypes.sizeof(counters)
            if not kernel32.K32GetProcessMemoryInfo(
                handle, ctypes.byref(counters), counters.cb
            ):
                raise OSError(ctypes.get_last_error(), "K32GetProcessMemoryInfo failed")
            handles = wintypes.DWORD(0)
            if not kernel32.GetProcessHandleCount(handle, ctypes.byref(handles)):
                raise OSError(ctypes.get_last_error(), "GetProcessHandleCount failed")
            return {
                "rss_kib": counters.WorkingSetSize // 1024,
                "peak_rss_kib": counters.PeakWorkingSetSize // 1024,
                "private_kib": counters.PrivateUsage // 1024,
                "paged_pool_kib": counters.QuotaPagedPoolUsage // 1024,
                "nonpaged_pool_kib": counters.QuotaNonPagedPoolUsage // 1024,
                "handles": int(handles.value),
            }
        finally:
            kernel32.CloseHandle(handle)

    # Linux /proc/<pid>/smaps_rollup
    fields = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        if line.startswith(("Rss:", "Pss:", "Swap:")):
            key, val, unit = line.split()
            if unit != "kB":
                raise ValueError(f"unexpected unit: {line}")
            fields[key] = int(val)
    if fields.get("Swap:", 0) != 0:
        raise RuntimeError(f"server swapped during measurement: {fields['Swap:']} kB")
    fd_count = len(list(Path(f"/proc/{pid}/fd").iterdir()))
    return {
        "rss_kib": fields["Rss:"],
        "pss_kib": fields.get("Pss:"),
        "swap_kib": fields.get("Swap:", 0),
        "handles": fd_count,
    }


def build_masked_binary_frame(payload):
    mask = secrets.token_bytes(4)
    n = len(payload)
    hdr = bytearray([0x82])  # FIN + binary
    if n <= 125:
        hdr.append(0x80 | n)
    elif n <= 65535:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return bytes(hdr) + masked


async def read_ws_frame(reader):
    hdr = await reader.readexactly(2)
    b0, b1 = hdr[0], hdr[1]
    if b1 & 0x80:
        raise RuntimeError("server sent masked frame")
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    payload = await reader.readexactly(length)
    return bool(b0 & 0x80), b0 & 0x0F, payload


async def open_ws_connection(host, port, local_ip=None, timeout=15.0):
    kw = {"local_addr": (local_ip, 0)} if local_ip else {}
    writer = None

    async def _connect_and_upgrade():
        nonlocal writer
        reader, writer = await asyncio.open_connection(host, port, **kw)
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        key = base64.b64encode(secrets.token_bytes(16))
        expected_accept = base64.b64encode(hashlib.sha1(key + WS_GUID).digest()).decode("ascii")
        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key.decode('ascii')}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        lines = head[:-4].decode("iso-8859-1").split("\r\n")
        if not lines[0].startswith("HTTP/1.1 101"):
            raise RuntimeError(f"upgrade rejected: {lines[0]!r}")
        accept = None
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "sec-websocket-accept":
                    accept = v.strip()
                    break
        if accept != expected_accept:
            raise RuntimeError("Sec-WebSocket-Accept mismatch")
        return reader, writer

    try:
        return await asyncio.wait_for(_connect_and_upgrade(), timeout=timeout)
    except BaseException:
        if writer is not None:
            abort_socket_writer(writer)
        raise


async def echo_one(reader, writer, payload, timeout=15.0):
    frame = build_masked_binary_frame(payload)

    async def _roundtrip():
        t0 = time.perf_counter_ns()
        writer.write(frame)
        await writer.drain()
        fin, opcode, got = await read_ws_frame(reader)
        elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
        if not fin or opcode != 0x2 or got != payload:
            raise RuntimeError(f"echo mismatch: fin={fin} opcode={opcode} len={len(got)}")
        return elapsed_us

    return await asyncio.wait_for(_roundtrip(), timeout=timeout)


def abort_socket_writer(writer):
    """Close with SO_LINGER(1, 0) so loopback TIME_WAIT does not starve next trial."""
    sock = writer.get_extra_info("socket")
    if sock is not None:
        linger_fmt = "HH" if sys.platform == "win32" else "ii"
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(linger_fmt, 1, 0))
        except OSError:
            pass
    writer.close()


async def stop_process(proc, timeout=5.0):
    """Terminate and reap a child process on every exit or failure path."""
    if proc.returncode is None:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
        except TimeoutError:
            proc.kill()
            await proc.wait()
    else:
        await proc.wait()


async def start_wsecho(binary, server_cpu, extra_args, startup_timeout=15.0):
    cmd = [binary, "--bind=127.0.0.1", "--port=0", "--quiet", "--no-deflate"] + extra_args
    if server_cpu is not None and sys.platform != "win32":
        cmd = ["taskset", "-c", str(server_cpu)] + cmd
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        line = await asyncio.wait_for(proc.stdout.readline(), timeout=startup_timeout)
        text = line.decode("utf-8", errors="replace").strip()
        if not text.lower().startswith("listening on "):
            await stop_process(proc)
            rest = ""
            try:
                raw_rest = await asyncio.wait_for(proc.stdout.read(4096), timeout=1.0)
                rest = raw_rest.decode("utf-8", errors="replace")
            except TimeoutError:
                pass
            raise RuntimeError(f"server failed to listen ({cmd}): {text} {rest}".strip())
        port = int(text.split()[-1])
        return proc, port
    except BaseException:
        await stop_process(proc)
        raise


async def run_trial(
    label,
    binary,
    conns,
    batch_size,
    payload_size,
    settle_s,
    server_cpu,
    extra_args,
    client_ip=None,
    startup_timeout=15.0,
    io_timeout=15.0,
):
    proc, port = await start_wsecho(binary, server_cpu, extra_args, startup_timeout=startup_timeout)
    clients = []
    try:
        await asyncio.sleep(0.2)
        baseline = query_process_memory(proc.pid)

        t_open_start = time.monotonic()
        for start in range(0, conns, batch_size):
            end = min(start + batch_size, conns)
            batch_results = await asyncio.gather(
                *(
                    open_ws_connection("127.0.0.1", port, local_ip=client_ip, timeout=io_timeout)
                    for _ in range(start, end)
                ),
                return_exceptions=True,
            )
            first_exc = None
            for item in batch_results:
                if isinstance(item, BaseException):
                    if first_exc is None:
                        first_exc = item
                else:
                    clients.append(item)
            if first_exc is not None:
                raise first_exc
        open_s = round(time.monotonic() - t_open_start, 3)

        await asyncio.sleep(settle_s)
        idle = query_process_memory(proc.pid)

        payload = bytes(((i * 131 + 17) ^ (i >> 3)) & 0xFF for i in range(payload_size))
        checkpoints = {}
        latencies = []
        milestones = {m for m in (100, 1000, conns) if m <= conns}
        for idx, (reader, writer) in enumerate(clients, start=1):
            latencies.append(await echo_one(reader, writer, payload, timeout=io_timeout))
            if idx in milestones:
                checkpoints[f"active_{idx}"] = query_process_memory(proc.pid)

        await asyncio.sleep(settle_s)
        post_idle = query_process_memory(proc.pid)

        lat_sorted = sorted(latencies)
        return {
            "variant": label,
            "binary": binary,
            "connections": conns,
            "payload_bytes": payload_size,
            "open_s": open_s,
            "baseline": baseline,
            "idle": idle,
            "checkpoints": checkpoints,
            "post_active_idle": post_idle,
            "echo_p50_us": round(statistics.median(lat_sorted), 2),
            "echo_p99_us": round(lat_sorted[(99 * len(lat_sorted) - 1) // 100], 2),
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    finally:
        for _, writer in clients:
            abort_socket_writer(writer)
        # Allow transports to finish closing sockets cleanly.
        await asyncio.sleep(0.2)
        await stop_process(proc, timeout=10.0)


def parse_variant(spec):
    if "=" not in spec:
        raise argparse.ArgumentTypeError("variant must be LABEL=BINARY_PATH")
    label, path = spec.split("=", 1)
    if not label or not path:
        raise argparse.ArgumentTypeError(f"invalid variant spec: {spec!r}")
    return label, path


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", action="append", required=True, type=parse_variant)
    parser.add_argument("--connections", type=int, default=10000)
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--payload-bytes", type=int, default=64)
    parser.add_argument("--pairs", type=int, default=3)
    parser.add_argument("--settle-s", type=float, default=1.0)
    parser.add_argument("--startup-timeout", type=float, default=15.0)
    parser.add_argument("--io-timeout", type=float, default=15.0)
    parser.add_argument("--server-cpu", type=int, default=None)
    parser.add_argument("--client-cpu", type=int, default=None)
    parser.add_argument("--extra-arg", action="append", default=[])
    parser.add_argument("--out-json", default=None)
    args = parser.parse_args(argv)

    labels = [l for l, _ in args.variant]
    if len(set(labels)) != len(labels):
        parser.error("variant labels must be unique")
    if args.connections <= 0:
        parser.error("--connections must be positive")
    if args.batch_size <= 0:
        parser.error("--batch-size must be positive")
    if args.payload_bytes < 0:
        parser.error("--payload-bytes must be non-negative")
    if args.pairs <= 0:
        parser.error("--pairs must be positive")
    if not math.isfinite(args.settle_s) or args.settle_s < 0:
        parser.error("--settle-s must be finite and non-negative")
    if not math.isfinite(args.startup_timeout) or args.startup_timeout <= 0:
        parser.error("--startup-timeout must be finite and positive")
    if not math.isfinite(args.io_timeout) or args.io_timeout <= 0:
        parser.error("--io-timeout must be finite and positive")
    return args


async def async_main(argv=None):
    args = parse_args(argv)

    if args.client_cpu is not None and sys.platform != "win32":
        os.sched_setaffinity(0, {args.client_cpu})

    labels = [l for l, _ in args.variant]
    binaries = dict(args.variant)
    n = len(labels)
    results = []

    run_seq = 0
    for trial in range(1, args.pairs + 1):
        shift = (trial - 1) % n
        order = labels[shift:] + labels[:shift]
        if ((trial - 1) // n) % 2 == 1:
            order = list(reversed(order))
        for label in order:
            run_seq += 1
            # Use a distinct 127.0.0.x client IP per run on Windows/Linux so
            # repeated 10,000-socket trials never collide on the 16,384-port
            # dynamic range while previous sockets drain TIME_WAIT.
            client_ip = (
                f"127.0.0.{1 + (run_seq % 200)}"
                if sys.platform in ("win32", "linux")
                else None
            )
            rec = await run_trial(
                label,
                binaries[label],
                args.connections,
                args.batch_size,
                args.payload_bytes,
                args.settle_s,
                args.server_cpu,
                args.extra_arg,
                client_ip=client_ip,
                startup_timeout=args.startup_timeout,
                io_timeout=args.io_timeout,
            )
            rec["trial"] = trial
            rec["order"] = "/".join(order)
            results.append(rec)
            idle = rec["idle"]
            post = rec["post_active_idle"]
            priv = f" priv={idle['private_kib']/1024:.1f} MiB" if "private_kib" in idle else ""
            priv_post = f" priv={post['private_kib']/1024:.1f} MiB" if "private_kib" in post else ""
            print(
                f"trial={trial}/{args.pairs} variant={label:<12} conns={args.connections} "
                f"open={rec['open_s']}s idle_rss={idle['rss_kib']/1024:.1f} MiB{priv} "
                f"post_rss={post['rss_kib']/1024:.1f} MiB{priv_post} "
                f"handles={idle['handles']}",
                flush=True,
            )

    summary = {}
    for label in labels:
        subset = [r for r in results if r["variant"] == label]
        idle_rss = [r["idle"]["rss_kib"] / 1024.0 for r in subset]
        post_rss = [r["post_active_idle"]["rss_kib"] / 1024.0 for r in subset]
        entry = {
            "n": len(subset),
            "idle_rss_mib_median": round(statistics.median(idle_rss), 2),
            "idle_rss_mib_min": round(min(idle_rss), 2),
            "idle_rss_mib_max": round(max(idle_rss), 2),
            "post_active_idle_rss_mib_median": round(statistics.median(post_rss), 2),
            "post_active_idle_rss_mib_min": round(min(post_rss), 2),
            "post_active_idle_rss_mib_max": round(max(post_rss), 2),
            "per_conn_idle_kib_median": round(
                statistics.median(
                    (r["idle"]["rss_kib"] - r["baseline"]["rss_kib"]) / args.connections
                    for r in subset
                ),
                2,
            ),
        }
        if "private_kib" in subset[0]["idle"]:
            idle_priv = [r["idle"]["private_kib"] / 1024.0 for r in subset]
            post_priv = [r["post_active_idle"]["private_kib"] / 1024.0 for r in subset]
            peak_rss = [r["post_active_idle"]["peak_rss_kib"] / 1024.0 for r in subset]
            np_pool = [r["idle"]["nonpaged_pool_kib"] / 1024.0 for r in subset]
            entry["idle_private_mib_median"] = round(statistics.median(idle_priv), 2)
            entry["post_active_idle_private_mib_median"] = round(statistics.median(post_priv), 2)
            entry["peak_rss_mib_median"] = round(statistics.median(peak_rss), 2)
            entry["idle_nonpaged_pool_mib_median"] = round(statistics.median(np_pool), 2)
        summary[label] = entry

    report = {
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "python": sys.version,
        },
        "config": {
            "connections": args.connections,
            "batch_size": args.batch_size,
            "payload_bytes": args.payload_bytes,
            "pairs": args.pairs,
            "settle_s": args.settle_s,
            "startup_timeout": args.startup_timeout,
            "io_timeout": args.io_timeout,
            "server_cpu": args.server_cpu,
            "client_cpu": args.client_cpu,
        },
        "summary": summary,
        "results": results,
    }

    if args.out_json:
        out_path = Path(args.out_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n")

    print("\n=== SUMMARY ===")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    asyncio.run(async_main())
