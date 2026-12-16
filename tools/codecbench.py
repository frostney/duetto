#!/usr/bin/env python3
"""Compare negotiated compression on Linux loopback with the same client in each run."""

import argparse
import asyncio
import json
import os
import statistics
from contextlib import asynccontextmanager
from pathlib import Path
from time import monotonic_ns

from websockets.asyncio.client import connect
from websockets.extensions.permessage_deflate import ClientPerMessageDeflateFactory


SERVER = Path(__file__).resolve().parents[1] / "build" / "wsecho"


def rss_kib(pid):
    fields = {}
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        if line.startswith(("Rss:", "Swap:")):
            key, value, unit = line.split()
            if unit != "kB":
                raise ValueError(line)
            fields[key] = int(value)
    if fields["Swap:"]:
        raise RuntimeError("server swapped during measurement")
    return fields["Rss:"]


@asynccontextmanager
async def echo_server(mode):
    command = [str(SERVER), "--bind=127.0.0.1", "--port=0", "--quiet"]
    if mode != "eager":
        command.append("--lazy-deflate" if mode == "lazy" else "--no-deflate")
    if os.environ.get("SERVER_CPU"):
        command[:0] = ["taskset", "-c", os.environ["SERVER_CPU"]]
    proc = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE)
    try:
        line = await asyncio.wait_for(proc.stdout.readline(), 10)
        if not line.startswith(b"listening on "):
            raise RuntimeError(f"server startup failed: {line!r}")
        yield proc.pid, f"ws://127.0.0.1:{int(line.split()[-1])}/"
    finally:
        if proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 5)
            except TimeoutError:
                proc.kill()
            except ProcessLookupError:
                pass
        await proc.wait()


async def echo(client, payload):
    async with asyncio.timeout(10):
        start = monotonic_ns()
        await client.send(payload)
        result = await client.recv()
        elapsed = monotonic_ns() - start
    if result != payload:
        raise RuntimeError("echo did not match the original message")
    return elapsed / 1000


def latency(samples):
    return {"p50_us": statistics.median(samples),
            "p99_us": sorted(samples)[(99 * len(samples) - 1) // 100]}


async def measure(mode, count, burst):
    # A bare offer exercises full-size windows and context takeover both ways.
    offers = [] if mode == "plain" else [
        ClientPerMessageDeflateFactory(client_max_window_bits=None)]
    small = b"Hello compressed world!"
    payload = b"a" * (2 << 20) if burst else small
    clients = []
    async with echo_server(mode) as (pid, uri):
        try:
            start = monotonic_ns()
            for _ in range(count):
                client = await connect(uri, proxy=None, compression=None, extensions=offers,
                                       ping_interval=None, max_size=2 * len(payload), open_timeout=10,
                                       close_timeout=2)
                clients.append(client)
                negotiated = client.response.headers.get("Sec-WebSocket-Extensions")
                if negotiated != ("permessage-deflate" if offers else None):
                    raise RuntimeError(f"unexpected negotiation: {negotiated!r}")
            result = {"mode": mode, "connections": count, "bytes": len(payload),
                      "upgrade_s": (monotonic_ns() - start) / 1e9, "idle_kib": rss_kib(pid)}
            samples = []
            for client in clients:
                samples.append(await echo(client, payload))
                if len(samples) in (100, 1000, count):
                    result[f"active_{len(samples)}_kib"] = rss_kib(pid)
            result["first"] = latency(samples)
            if burst:
                await asyncio.sleep(6)  # The server's default idle trim clock is five seconds.
                result["after_idle_kib"] = rss_kib(pid)
                small = payload[:4096]  # Reuse the dictionary after releasing scratch space.
            result["next"] = latency([await echo(c, small) for c in clients])
            return result
        finally:
            # Keep every connection open until the last sample, then close in batches.
            for start in range(0, len(clients), 100):
                await asyncio.gather(*(c.close() for c in clients[start:start + 100]),
                                     return_exceptions=True)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connections", type=int, default=1000)
    parser.add_argument("--pairs", type=int, default=1)
    parser.add_argument("--burst", action="store_true", help="send 2 MiB then measure idle recovery")
    parser.add_argument("--plain", action="store_true", help="run the uncompressed control only")
    args = parser.parse_args()
    if min(args.connections, args.pairs) < 1:
        parser.error("connections and pairs must be positive")
    if os.environ.get("CLIENT_CPU"):
        os.sched_setaffinity(0, {int(os.environ["CLIENT_CPU"])})
    modes = ["plain"] if args.plain else ["eager", "lazy"]
    for trial in range(args.pairs):
        for mode in modes:
            data = await measure(mode, args.connections, args.burst)
            print(json.dumps({"trial": trial + 1, **data}), flush=True)
        modes.reverse()


if __name__ == "__main__":
    asyncio.run(main())
