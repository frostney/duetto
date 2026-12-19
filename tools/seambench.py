#!/usr/bin/env python3
"""Controlled alternating WebSocket throughput re-baseline and control harness.

Runs repeated, rotated-order comparisons across server binaries using
uWebSockets' load_test with optional same-binary controls, byte-exact
pre-flight echo verification, CPU pinning, and Linux host telemetry
(kernel, governor, load average, /proc/stat CPU steal ticks).

Pure Python 3 standard library — no external packages required.
"""

import argparse
import base64
import csv
import hashlib
import json
import math
import os
import platform
import random
import secrets
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# Two-sided 95% Student-t critical values (alpha=0.05, two-tailed) by df.
_T_CRIT_95 = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
    26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
}


def t_critical_95(df):
    """Return two-sided 95% Student-t critical value for df >= 1."""
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    # Cornish-Fisher / Abramowitz & Stegun approximation for df > 30.
    z = 1.959963984540054
    return z + (z ** 3 + z) / (4.0 * df) + (5 * z ** 5 + 16 * z ** 3 + 3 * z) / (96.0 * df * df)


def parse_cpu_list(spec):
    """Parse Linux sysfs cpulist like '0-7,16-23' or '10,26' into sorted ints."""
    cpus = []
    for part in spec.strip().split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            cpus.extend(range(int(lo), int(hi) + 1))
        else:
            cpus.append(int(part))
    return sorted(set(cpus))


def cpu_topology_info(cpu):
    """Read Linux sysfs thread siblings and L3 shared CPUs for one logical CPU."""
    base = Path(f"/sys/devices/system/cpu/cpu{cpu}")
    siblings = []
    l3_shared = []
    sib_p = base / "topology/thread_siblings_list"
    l3_p = base / "cache/index3/shared_cpu_list"
    if sib_p.exists():
        siblings = parse_cpu_list(sib_p.read_text())
    if l3_p.exists():
        l3_shared = parse_cpu_list(l3_p.read_text())
    other_siblings = [c for c in siblings if c != cpu]
    return {
        "cpu": cpu,
        "thread_siblings": siblings,
        "other_siblings": other_siblings,
        "l3_shared": l3_shared,
    }


def parse_proc_stat_all():
    """Return dict mapping 'cpu' and int CPU ids to (total, steal, idle) ticks."""
    p = Path("/proc/stat")
    if not p.exists():
        return None
    out = {}
    for line in p.read_text().splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        key = parts[0]
        vals = [int(x) for x in parts[1:]]
        total = sum(vals)
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        steal = vals[7] if len(vals) > 7 else 0
        if key == "cpu":
            out["cpu"] = (total, steal, idle)
        elif key[3:].isdigit():
            out[int(key[3:])] = (total, steal, idle)
    return out


def parse_proc_stat_cpu():
    """Return (total_ticks, steal_ticks, idle_ticks) from /proc/stat, or None."""
    stats = parse_proc_stat_all()
    if not stats:
        return None
    return stats.get("cpu")


def cpu_busy_pct(before, after, cpu_id):
    """Compute per-CPU busy % between two parse_proc_stat_all() snapshots."""
    if not before or not after or cpu_id not in before or cpu_id not in after:
        return None
    dt = after[cpu_id][0] - before[cpu_id][0]
    di = after[cpu_id][2] - before[cpu_id][2]
    if dt <= 0:
        return None
    return round(100.0 * (1.0 - di / dt), 2)


def read_cpu_freq_khz(cpu):
    p = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_cur_freq")
    if not p.exists():
        return None
    try:
        return int(p.read_text().strip())
    except (OSError, ValueError):
        return None


def select_quiet_core_pair(sample_s=10.0):
    """Sample all online physical cores for sample_s and pick two quietest cores sharing L3."""
    s1 = parse_proc_stat_all()
    if not s1:
        raise RuntimeError("/proc/stat unavailable for --auto-quiet-cores")
    time.sleep(sample_s)
    s2 = parse_proc_stat_all()

    online = sorted(k for k in s1 if isinstance(k, int) and k in s2)
    # Group logical CPUs into physical cores using thread_siblings_list.
    seen_cores = {}
    for c in online:
        topo = cpu_topology_info(c)
        sibs = tuple(topo["thread_siblings"] or [c])
        if sibs in seen_cores:
            continue
        primary = sibs[0]
        others = [x for x in sibs if x != primary]
        l3_key = tuple(topo["l3_shared"]) if topo["l3_shared"] else (0,)
        p_busy = cpu_busy_pct(s1, s2, primary) or 0.0
        o_busy = sum((cpu_busy_pct(s1, s2, x) or 0.0) for x in others)
        seen_cores[sibs] = {
            "primary": primary,
            "siblings": list(others),
            "l3_key": l3_key,
            "primary_busy_pct": p_busy,
            "sibling_busy_pct": round(o_busy, 2),
            "total_core_busy_pct": round(p_busy + o_busy, 2),
        }

    # Pick the L3 domain whose two quietest physical cores have the lowest combined busy %.
    by_l3 = {}
    for info in seen_cores.values():
        by_l3.setdefault(info["l3_key"], []).append(info)
    best_pair = None
    best_score = None
    for l3_cores in by_l3.values():
        if len(l3_cores) < 2:
            continue
        ranked = sorted(l3_cores, key=lambda x: (x["total_core_busy_pct"], x["primary"]))
        pair = (ranked[0], ranked[1])
        score = pair[0]["total_core_busy_pct"] + pair[1]["total_core_busy_pct"]
        if best_score is None or score < best_score:
            best_score = score
            best_pair = pair
    if best_pair is None:
        all_ranked = sorted(seen_cores.values(), key=lambda x: (x["total_core_busy_pct"], x["primary"]))
        if len(all_ranked) < 2:
            raise RuntimeError("fewer than 2 physical cores detected")
        best_pair = (all_ranked[0], all_ranked[1])

    scan_rows = sorted(
        [
            {
                "primary": v["primary"],
                "siblings": v["siblings"],
                "primary_busy_pct": v["primary_busy_pct"],
                "sibling_busy_pct": v["sibling_busy_pct"],
                "total_core_busy_pct": v["total_core_busy_pct"],
            }
            for v in seen_cores.values()
        ],
        key=lambda x: x["primary"],
    )
    return best_pair[0]["primary"], best_pair[1]["primary"], {
        "sample_s": sample_s,
        "chosen_server_cpu": best_pair[0]["primary"],
        "chosen_client_cpu": best_pair[1]["primary"],
        "cores": scan_rows,
    }


def cpu_telemetry(cpus):
    """Collect Linux CPU governor, frequency, and load average snapshot."""
    info = {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
    }
    try:
        la = os.getloadavg()
        info["loadavg"] = [round(x, 3) for x in la]
    except OSError:
        pass
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text().splitlines():
            if line.lower().startswith("model name"):
                info["cpu_model"] = line.split(":", 1)[1].strip()
                break
    govs = {}
    epps = {}
    freqs = {}
    topos = {}
    for cpu in cpus:
        if cpu is None:
            continue
        base = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq")
        g = base / "scaling_governor"
        e = base / "energy_performance_preference"
        f = base / "scaling_cur_freq"
        if g.exists():
            govs[str(cpu)] = g.read_text().strip()
        if e.exists():
            epps[str(cpu)] = e.read_text().strip()
        if f.exists():
            try:
                freqs[str(cpu)] = int(f.read_text().strip())
            except ValueError:
                pass
        topo = cpu_topology_info(cpu)
        if topo["thread_siblings"] or topo["l3_shared"]:
            topos[str(cpu)] = topo
    if govs:
        info["governors"] = govs
    if epps:
        info["epp"] = epps
    if freqs:
        info["scaling_cur_freq_khz"] = freqs
    if topos:
        info["topology"] = topos
    return info


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def build_client_frame(opcode, payload):
    mask_key = secrets.token_bytes(4)
    n = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if n <= 125:
        header.append(0x80 | n)
    elif n <= 65535:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return bytes(header) + masked


def read_server_frame(sock):
    hdr = recv_exact(sock, 2)
    b0, b1 = hdr[0], hdr[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    if b1 & 0x80:
        raise RuntimeError("server sent masked frame")
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(sock, 8))[0]
    payload = recv_exact(sock, length)
    return fin, opcode, payload


def verify_echo_server(port, sizes, use_ssl=False, ca_cert=None):
    """Verify HTTP 101 accept header and exact byte-for-byte echo at every size."""
    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if use_ssl:
        ctx = ssl.create_default_context(cafile=ca_cert)
        if ca_cert is None:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        sock = ctx.wrap_socket(raw_sock, server_hostname="localhost")
    else:
        sock = raw_sock
    try:
        key = base64.b64encode(secrets.token_bytes(16))
        expected_accept = base64.b64encode(hashlib.sha1(key + WS_GUID).digest()).decode("ascii")
        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key.decode('ascii')}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        resp = bytearray()
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError("EOF before 101 response")
            resp.extend(chunk)
        head, tail = bytes(resp).split(b"\r\n\r\n", 1)
        if tail:
            raise RuntimeError(f"unexpected trailing bytes after 101: {len(tail)}")
        lines = head.decode("iso-8859-1").split("\r\n")
        if not lines[0].startswith("HTTP/1.1 101"):
            raise RuntimeError(f"expected HTTP/1.1 101, got: {lines[0]!r}")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept") != expected_accept:
            raise RuntimeError("Sec-WebSocket-Accept mismatch")

        for size in sizes:
            # Binary pattern with non-trivial byte distribution.
            payload = bytes(((i * 131 + 17) ^ (i >> 3)) & 0xFF for i in range(size))
            sock.sendall(build_client_frame(0x2, payload))
            fin, opcode, got = read_server_frame(sock)
            if not fin or opcode != 0x2 or got != payload:
                raise RuntimeError(
                    f"binary echo verification failed at size={size}: "
                    f"fin={fin} opcode={opcode} got_len={len(got)}"
                )
            # ASCII text pattern.
            text_payload = bytes(33 + ((i * 31 + 7) % 94) for i in range(size))
            sock.sendall(build_client_frame(0x1, text_payload))
            fin, opcode, got = read_server_frame(sock)
            if not fin or opcode != 0x1 or got != text_payload:
                raise RuntimeError(
                    f"text echo verification failed at size={size}: "
                    f"fin={fin} opcode={opcode} got_len={len(got)}"
                )

        # Clean close handshake.
        sock.sendall(build_client_frame(0x8, struct.pack("!H", 1000)))
    finally:
        sock.close()


def reserve_ephemeral_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(cmd, server_cpu):
    full_cmd = (["taskset", "-c", str(server_cpu)] if server_cpu is not None else []) + cmd
    log = tempfile.TemporaryFile(mode="w+b")
    proc = subprocess.Popen(full_cmd, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 10.0
    bound_port = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        log.seek(0)
        text = log.read().decode("utf-8", errors="replace")
        for line in text.splitlines():
            if "listening" in line.lower():
                parts = line.strip().split()
                for token in reversed(parts):
                    if token.isdigit():
                        bound_port = int(token)
                        break
                break
        if bound_port is not None:
            return proc, log, bound_port
        time.sleep(0.05)
    log.seek(0)
    err = log.read().decode("utf-8", errors="replace")
    stop_server(proc, log)
    raise RuntimeError(f"server did not listen ({full_cmd}): {err[-500:]}")


def stop_server(proc, log):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    log.close()


def score_load_test_windows(windows, min_windows=3):
    """Validate completeness and score uWebSockets load_test 4-second windows.

    The published method requires 1 ramp-up window plus at least 2 complete
    post-ramp 4-second windows (min_windows=3). Incomplete runs are rejected
    rather than scored from a single post-ramp window.
    """
    if min_windows < 2:
        raise ValueError(f"min_windows must be >= 2, got {min_windows}")
    if len(windows) < min_windows:
        raise ValueError(
            f"incomplete load_test run: got {len(windows)} window(s) ({windows}), "
            f"need at least {min_windows} (1 ramp + {min_windows - 1} post-ramp)"
        )
    post_ramp = list(windows[1:])
    return {
        "windows": list(windows),
        "ramp_window": windows[0],
        "post_ramp_windows": post_ramp,
        "best_post_ramp": max(post_ramp),
        "median_post_ramp": statistics.median(post_ramp),
        "mean_post_ramp": statistics.fmean(post_ramp),
    }


def run_load_test(load_test_bin, port, size, conns, dur, client_cpu, use_ssl,
                  server_cpu=None, min_windows=3):
    stdbuf = shutil.which("stdbuf") or shutil.which("gstdbuf")
    if not stdbuf:
        raise RuntimeError("GNU stdbuf (or gstdbuf) is required")
    cmd = []
    if client_cpu is not None:
        cmd.extend(["taskset", "-c", str(client_cpu)])
    cmd.extend([
        stdbuf, "-oL",
        load_test_bin,
        str(conns), "127.0.0.1", str(port),
        "1" if use_ssl else "0",
        "0",
        str(size),
    ])

    srv_sibs = cpu_topology_info(server_cpu)["other_siblings"] if server_cpu is not None else []
    cli_sibs = cpu_topology_info(client_cpu)["other_siblings"] if client_cpu is not None else []
    try:
        load_before = [round(x, 3) for x in os.getloadavg()]
    except OSError:
        load_before = None

    freq_samples = {"server": [], "client": []}
    stop_sampler = threading.Event()

    def sample_freqs():
        while not stop_sampler.is_set():
            if server_cpu is not None:
                fk = read_cpu_freq_khz(server_cpu)
                if fk is not None:
                    freq_samples["server"].append(fk / 1000.0)
            if client_cpu is not None:
                fk = read_cpu_freq_khz(client_cpu)
                if fk is not None:
                    freq_samples["client"].append(fk / 1000.0)
            stop_sampler.wait(1.0)

    sampler_thread = threading.Thread(target=sample_freqs, daemon=True)
    stat_before = parse_proc_stat_all()
    t0 = time.monotonic()
    sampler_thread.start()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        stdout, stderr = proc.communicate(timeout=dur)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            stdout, stderr = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
        rc = 124
    finally:
        stop_sampler.set()
        sampler_thread.join(timeout=2.0)
    elapsed_s = time.monotonic() - t0
    stat_after = parse_proc_stat_all()
    try:
        load_after = [round(x, 3) for x in os.getloadavg()]
    except OSError:
        load_after = None

    steal_pct = None
    if stat_before and stat_after and "cpu" in stat_before and "cpu" in stat_after:
        dt = stat_after["cpu"][0] - stat_before["cpu"][0]
        ds = stat_after["cpu"][1] - stat_before["cpu"][1]
        if dt > 0:
            steal_pct = round(100.0 * ds / dt, 4)

    srv_busy = cpu_busy_pct(stat_before, stat_after, server_cpu) if server_cpu is not None else None
    cli_busy = cpu_busy_pct(stat_before, stat_after, client_cpu) if client_cpu is not None else None
    srv_sib_busy = (
        round(sum((cpu_busy_pct(stat_before, stat_after, c) or 0.0) for c in srv_sibs), 2)
        if srv_sibs and stat_before and stat_after else None
    )
    cli_sib_busy = (
        round(sum((cpu_busy_pct(stat_before, stat_after, c) or 0.0) for c in cli_sibs), 2)
        if cli_sibs and stat_before and stat_after else None
    )

    if rc not in (0, 124):
        raise RuntimeError(f"load_test exited early with {rc}: {stderr[-400:]}")

    windows = []
    for line in stdout.splitlines():
        if "Msg/sec:" in line:
            part = line.split("Msg/sec:", 1)[1].strip().split()[0]
            windows.append(float(part))
    try:
        scored = score_load_test_windows(windows, min_windows=min_windows)
    except ValueError as exc:
        raise RuntimeError(f"{exc}; stderr={stderr[-300:]}") from exc
    return {
        "rc": rc,
        "elapsed_s": round(elapsed_s, 3),
        **scored,
        "steal_pct": steal_pct,
        "load_1m_before": load_before[0] if load_before else None,
        "load_1m_after": load_after[0] if load_after else None,
        "server_cpu_busy_pct": srv_busy,
        "server_sibling_busy_pct": srv_sib_busy,
        "client_cpu_busy_pct": cli_busy,
        "client_sibling_busy_pct": cli_sib_busy,
        "server_freq_mhz_mean": round(statistics.fmean(freq_samples["server"]), 1) if freq_samples["server"] else None,
        "server_freq_mhz_min": round(min(freq_samples["server"]), 1) if freq_samples["server"] else None,
        "client_freq_mhz_mean": round(statistics.fmean(freq_samples["client"]), 1) if freq_samples["client"] else None,
        "client_freq_mhz_min": round(min(freq_samples["client"]), 1) if freq_samples["client"] else None,
    }


def build_group_orders(labels, groups):
    """Rotated cyclic + reversed permutations across groups."""
    n = len(labels)
    orders = []
    for g in range(groups):
        shift = g % n
        base = labels[shift:] + labels[:shift]
        if (g // n) % 2 == 1:
            base = list(reversed(base))
        orders.append(base)
    return orders


def build_abba_orders(labels, groups):
    """Counterbalanced time-symmetric ABBA/BAAB orders for 4 labels [A1, B1, A2, B2].

    Every single block places A at positions {1, 4} and B at {2, 3} (or vice versa),
    cancelling linear temporal drift within each block. Alternating ABBA and BAAB
    cancels quadratic drift across pairs of blocks, and rotating copies across
    4-block cycles places every copy in every position equally.
    """
    if len(labels) != 4:
        raise ValueError("abba order mode requires exactly 4 variants: A1, B1, A2, B2")
    a1, b1, a2, b2 = labels
    cycle = [
        [a1, b1, b2, a2],
        [b1, a1, a2, b2],
        [a2, b2, b1, a1],
        [b2, a2, a1, b1],
    ]
    return [cycle[g % 4] for g in range(groups)]


def paired_uncertainty(deltas, threshold_pct=-2.0, boot_resamples=10000, seed=20261216):
    """Quantify uncertainty of paired block % deltas against threshold_pct.

    Confidence intervals and threshold exclusion require at least 2 blocks.
    With a single block, intervals and the exclusion conclusion are returned
    as None rather than claiming zero variance.
    """
    n = len(deltas)
    if n == 0:
        raise ValueError("paired_uncertainty requires at least 1 delta")
    mean_d = statistics.fmean(deltas)
    med_d = statistics.median(deltas)

    # Hodges-Lehmann pseudomedian (exact median of Walsh averages).
    walsh = [0.5 * (deltas[i] + deltas[j]) for i in range(n) for j in range(i, n)]
    hl = statistics.median(walsh)

    if n < 2:
        return {
            "n_blocks": n,
            "inference_available": False,
            "mean_pct": round(mean_d, 3),
            "median_pct": round(med_d, 3),
            "hodges_lehmann_pct": round(hl, 3),
            "stdev_pct": None,
            "se_pct": None,
            "min_pct": round(min(deltas), 3),
            "max_pct": round(max(deltas), 3),
            "t_ci95_pct": None,
            "boot_mean_ci95_pct": None,
            "boot_median_ci95_pct": None,
            "threshold_pct": threshold_pct,
            "t_stat_vs_threshold": None,
            "ci95_excludes_regression_beyond_threshold": None,
        }

    sd_d = statistics.stdev(deltas)
    se_d = sd_d / math.sqrt(n)
    t_crit = t_critical_95(n - 1)
    t_lo = mean_d - t_crit * se_d
    t_hi = mean_d + t_crit * se_d

    # Deterministic percentile bootstrap 95% CIs for mean and median.
    rng = random.Random(seed)
    boot_means = []
    boot_meds = []
    for _ in range(boot_resamples):
        sample = [deltas[rng.randrange(n)] for _ in range(n)]
        boot_means.append(statistics.fmean(sample))
        boot_meds.append(statistics.median(sample))
    boot_means.sort()
    boot_meds.sort()
    lo_idx = int(0.025 * boot_resamples)
    hi_idx = min(boot_resamples - 1, int(0.975 * boot_resamples))

    # One-sided t statistic against threshold_pct (H0: mean <= threshold_pct).
    t_stat_vs_thresh = (mean_d - threshold_pct) / se_d if se_d > 0 else (
        float("inf") if mean_d > threshold_pct else float("-inf")
    )
    return {
        "n_blocks": n,
        "inference_available": True,
        "mean_pct": round(mean_d, 3),
        "median_pct": round(med_d, 3),
        "hodges_lehmann_pct": round(hl, 3),
        "stdev_pct": round(sd_d, 3),
        "se_pct": round(se_d, 3),
        "min_pct": round(min(deltas), 3),
        "max_pct": round(max(deltas), 3),
        "t_ci95_pct": [round(t_lo, 3), round(t_hi, 3)],
        "boot_mean_ci95_pct": [round(boot_means[lo_idx], 3), round(boot_means[hi_idx], 3)],
        "boot_median_ci95_pct": [round(boot_meds[lo_idx], 3), round(boot_meds[hi_idx], 3)],
        "threshold_pct": threshold_pct,
        "t_stat_vs_threshold": round(t_stat_vs_thresh, 3) if math.isfinite(t_stat_vs_thresh) else str(t_stat_vs_thresh),
        "ci95_excludes_regression_beyond_threshold": bool(t_lo > threshold_pct and boot_means[lo_idx] > threshold_pct),
    }


def parse_variant_spec(spec):
    if "=" not in spec:
        raise argparse.ArgumentTypeError("variant must be LABEL=BINARY_OR_COMMAND")
    label, cmd_str = spec.split("=", 1)
    if not label or not cmd_str:
        raise argparse.ArgumentTypeError(f"invalid variant spec: {spec!r}")
    return label, cmd_str


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--variant",
        action="append",
        required=True,
        type=parse_variant_spec,
        help="Variant spec LABEL=CMD (use {port} placeholder if command takes custom port arg; "
             "otherwise --quiet --no-deflate --port={port} is appended for wsecho-style binaries)",
    )
    parser.add_argument("--load-test", required=True, help="Path to uWebSockets load_test binary")
    parser.add_argument("--sizes", type=int, nargs="+", default=[20, 1024])
    parser.add_argument("--groups", type=int, default=6, help="Number of rotated groups")
    parser.add_argument("--dur", type=int, default=14, help="Seconds per load_test run")
    parser.add_argument("--min-windows", type=int, default=3,
                        help="Minimum 4-second Msg/sec windows required for a complete trial "
                             "(default 3: 1 ramp + 2 post-ramp windows)")
    parser.add_argument("--max-incomplete-retries", type=int, default=0,
                        help="Retries per trial purely on window-count incompleteness "
                             "(independent of score; rejected attempts are disclosed in invalid_records)")
    parser.add_argument("--conns", type=int, default=100, help="Concurrent connections")
    parser.add_argument("--server-cpu", type=int, default=None, help="Pin server with taskset -c")
    parser.add_argument("--client-cpu", type=int, default=None, help="Pin client with taskset -c")
    parser.add_argument("--auto-quiet-cores", type=float, default=0.0,
                        help="If > 0, sample /proc/stat for N seconds and auto-pick the two quietest "
                             "physical cores sharing an L3 cache (overrides --server-cpu/--client-cpu)")
    parser.add_argument("--order-mode", choices=["cyclic", "abba"], default="cyclic",
                        help="Group permutation strategy (abba requires 4 variants A1,B1,A2,B2)")
    parser.add_argument("--size-outer", action="store_true",
                        help="Run all blocks for one payload size before advancing to the next size "
                             "(minimizes intra-block elapsed time)")
    parser.add_argument("--ssl", action="store_true", help="Benchmark wss:// (passes ssl=1 to load_test)")
    parser.add_argument("--ca-cert", default=None, help="CA PEM for pre-flight wss:// verification")
    parser.add_argument("--control-pair", action="append", nargs=2, metavar=("A", "A2"), default=[],
                        help="Repeatable pair of variant labels that run the same binary (same-binary control)")
    parser.add_argument("--compare-pair", nargs=2, metavar=("BASE", "CAND"), default=None,
                        help="Two variant labels to summarize paired delta (CAND - BASE) / BASE")
    parser.add_argument("--compare-groups", nargs=2, metavar=("BASE_CSV", "CAND_CSV"), default=None,
                        help="Comma-separated base and candidate label groups (e.g. 0.1.0,0.1.0-ctrl 0.3.0,0.3.0-ctrl) "
                             "for counterbalanced block-mean paired uncertainty vs -2%%")
    parser.add_argument("--out-csv", default=None, help="Write per-run raw measurements CSV")
    parser.add_argument("--out-json", default=None, help="Write full report JSON")
    args = parser.parse_args(argv)

    variants = dict(args.variant)
    labels = [label for label, _ in args.variant]
    if len(variants) != len(labels):
        parser.error("variant labels must be unique")
    if args.groups < 1:
        parser.error("--groups must be >= 1")
    if (args.compare_pair or args.compare_groups) and args.groups < 2:
        parser.error("--compare-pair and --compare-groups require --groups >= 2 for confidence intervals")
    if args.order_mode == "abba" and len(labels) != 4:
        parser.error("--order-mode abba requires exactly 4 variants: A1, B1, A2, B2")
    if args.min_windows < 2:
        parser.error("--min-windows must be >= 2")
    if len(set(args.sizes)) != len(args.sizes):
        parser.error("--sizes values must be unique")
    if any(size < 0 for size in args.sizes):
        parser.error("--sizes values must be non-negative")
    if args.dur <= 0:
        parser.error("--dur must be positive")
    if args.conns <= 0:
        parser.error("--conns must be positive")
    if args.max_incomplete_retries < 0:
        parser.error("--max-incomplete-retries must be non-negative")

    for a_lbl, a2_lbl in args.control_pair:
        for lbl in (a_lbl, a2_lbl):
            if lbl not in variants:
                parser.error(f"unknown --control-pair label: {lbl!r}")
        if a_lbl == a2_lbl:
            parser.error(f"--control-pair labels must be distinct: {a_lbl!r}")

    if args.compare_pair:
        base_lbl, cand_lbl = args.compare_pair
        for lbl in (base_lbl, cand_lbl):
            if lbl not in variants:
                parser.error(f"unknown --compare-pair label: {lbl!r}")
        if base_lbl == cand_lbl:
            parser.error(f"--compare-pair labels must be distinct: {base_lbl!r}")

    if args.compare_groups:
        base_lbls = [x.strip() for x in args.compare_groups[0].split(",") if x.strip()]
        cand_lbls = [x.strip() for x in args.compare_groups[1].split(",") if x.strip()]
        if not base_lbls or not cand_lbls:
            parser.error("--compare-groups requires non-empty base and candidate label lists")
        if len(set(base_lbls)) != len(base_lbls) or len(set(cand_lbls)) != len(cand_lbls):
            parser.error("--compare-groups labels within each group must be unique")
        for lbl in base_lbls + cand_lbls:
            if lbl not in variants:
                parser.error(f"unknown --compare-groups label: {lbl!r}")
        overlap = set(base_lbls) & set(cand_lbls)
        if overlap:
            parser.error(f"--compare-groups base and candidate overlap: {sorted(overlap)}")
        if args.order_mode == "abba":
            expected_pair = ({labels[0], labels[2]}, {labels[1], labels[3]})
            actual_pair = (set(base_lbls), set(cand_lbls))
            if actual_pair != expected_pair and actual_pair != (expected_pair[1], expected_pair[0]):
                parser.error(
                    "--order-mode abba --compare-groups must pair the counterbalanced "
                    f"positional groups {{{labels[0]}, {labels[2]}}} and {{{labels[1]}, {labels[3]}}}"
                )
    return args


def main(argv=None):
    args = parse_args(argv)
    variants = dict(args.variant)
    labels = [label for label, _ in args.variant]

    quiet_scan = None
    if args.auto_quiet_cores > 0:
        args.server_cpu, args.client_cpu, quiet_scan = select_quiet_core_pair(args.auto_quiet_cores)
        print(
            f"auto-quiet-cores ({args.auto_quiet_cores}s): "
            f"server_cpu={args.server_cpu} client_cpu={args.client_cpu}",
            flush=True,
        )

    if args.order_mode == "abba":
        orders = build_abba_orders(labels, args.groups)
    else:
        orders = build_group_orders(labels, args.groups)
    start_meta = cpu_telemetry([args.server_cpu, args.client_cpu])
    if quiet_scan is not None:
        start_meta["quiet_core_scan"] = quiet_scan
    records = []
    invalid_records = []

    # Pre-flight byte-exact echo verification for every variant.
    verified = {}
    for label in labels:
        port = reserve_ephemeral_port()
        raw_cmd = variants[label]
        if "{port}" in raw_cmd:
            cmd = raw_cmd.format(port=port).split()
        else:
            cmd = raw_cmd.split() + ["--quiet", "--no-deflate", f"--port={port}"]
        proc, log, bound_port = start_server(cmd, args.server_cpu)
        try:
            verify_echo_server(bound_port, args.sizes, use_ssl=args.ssl, ca_cert=args.ca_cert)
            verified[label] = True
        finally:
            stop_server(proc, log)

    def run_one(run_idx, g_idx, pos, order, label, size):
        attempts = args.max_incomplete_retries + 1
        res = None
        for attempt in range(1, attempts + 1):
            port = reserve_ephemeral_port()
            raw_cmd = variants[label]
            if "{port}" in raw_cmd:
                cmd = raw_cmd.format(port=port).split()
            else:
                cmd = raw_cmd.split() + ["--quiet", "--no-deflate", f"--port={port}"]
            proc, log, bound_port = start_server(cmd, args.server_cpu)
            try:
                res = run_load_test(
                    args.load_test,
                    bound_port,
                    size,
                    args.conns,
                    args.dur,
                    args.client_cpu,
                    args.ssl,
                    server_cpu=args.server_cpu,
                    min_windows=args.min_windows,
                )
                break
            except RuntimeError as exc:
                if "incomplete load_test run:" in str(exc):
                    invalid_records.append({
                        "run": run_idx,
                        "attempt": attempt,
                        "group": g_idx,
                        "pos_in_group": pos,
                        "group_order": "/".join(order),
                        "variant": label,
                        "size": size,
                        "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "reason": str(exc),
                    })
                    print(
                        f"INVALID (incomplete) group={g_idx}/{args.groups} pos={pos} "
                        f"variant={label} size={size} attempt={attempt}/{attempts}: {exc}",
                        flush=True,
                    )
                    if attempt < attempts:
                        continue
                raise
            finally:
                stop_server(proc, log)

        rec = {
            "run": run_idx,
            "group": g_idx,
            "pos_in_group": pos,
            "group_order": "/".join(order),
            "variant": label,
            "size": size,
            "conns": args.conns,
            "ssl": args.ssl,
            "server_cpu": args.server_cpu,
            "client_cpu": args.client_cpu,
            "dur_s": args.dur,
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            **res,
        }
        records.append(rec)
        print(
            f"group={g_idx}/{args.groups} pos={pos} variant={label:<14} "
            f"size={size:<6} best={res['best_post_ramp']:10.1f} "
            f"mean={res['mean_post_ramp']:10.1f} steal={res['steal_pct']}% "
            f"sib={res['server_sibling_busy_pct']}/{res['client_sibling_busy_pct']}% "
            f"mhz={res['server_freq_mhz_mean']}/{res['client_freq_mhz_mean']} "
            f"load1={res['load_1m_before']}->{res['load_1m_after']} "
            f"windows={[round(w, 1) for w in res['windows']]}",
            flush=True,
        )

    run_idx = 0
    if args.size_outer:
        for size in args.sizes:
            for g_idx, order in enumerate(orders, start=1):
                for pos, label in enumerate(order, start=1):
                    run_idx += 1
                    run_one(run_idx, g_idx, pos, order, label, size)
    else:
        for g_idx, order in enumerate(orders, start=1):
            for pos, label in enumerate(order, start=1):
                for size in args.sizes:
                    run_idx += 1
                    run_one(run_idx, g_idx, pos, order, label, size)

    end_meta = cpu_telemetry([args.server_cpu, args.client_cpu])

    # Summary statistics per size and variant.
    summary = {"by_size": {}}
    for size in args.sizes:
        size_summary = {"variants": {}}
        for label in labels:
            s_recs = [r for r in records if r["size"] == size and r["variant"] == label]
            vals_best = [r["best_post_ramp"] for r in s_recs]
            vals_mean = [r["mean_post_ramp"] for r in s_recs]
            steals = [r["steal_pct"] for r in s_recs if r["steal_pct"] is not None]
            s_freqs = [r["server_freq_mhz_mean"] for r in s_recs if r["server_freq_mhz_mean"] is not None]
            s_sibs = [r["server_sibling_busy_pct"] for r in s_recs if r["server_sibling_busy_pct"] is not None]
            c_sibs = [r["client_sibling_busy_pct"] for r in s_recs if r["client_sibling_busy_pct"] is not None]
            size_summary["variants"][label] = {
                "n": len(vals_best),
                "best_median": round(statistics.median(vals_best), 2),
                "best_min": round(min(vals_best), 2),
                "best_max": round(max(vals_best), 2),
                "mean_median": round(statistics.median(vals_mean), 2),
                "mean_min": round(min(vals_mean), 2),
                "mean_max": round(max(vals_mean), 2),
                "max_steal_pct": max(steals) if steals else None,
                "server_freq_mhz_median": round(statistics.median(s_freqs), 1) if s_freqs else None,
                "server_sibling_busy_median_pct": round(statistics.median(s_sibs), 2) if s_sibs else None,
                "client_sibling_busy_median_pct": round(statistics.median(c_sibs), 2) if c_sibs else None,
            }

        if args.control_pair:
            ctrl_summaries = []
            for a_lbl, a2_lbl in args.control_pair:
                ctrl_gaps = []
                ctrl_signed = []
                ctrl_mean_gaps = []
                for g_idx in range(1, args.groups + 1):
                    a_rec = next(r for r in records if r["group"] == g_idx and r["size"] == size and r["variant"] == a_lbl)
                    a2_rec = next(r for r in records if r["group"] == g_idx and r["size"] == size and r["variant"] == a2_lbl)
                    mean_pair = 0.5 * (a_rec["best_post_ramp"] + a2_rec["best_post_ramp"])
                    ctrl_gaps.append(100.0 * abs(a2_rec["best_post_ramp"] - a_rec["best_post_ramp"]) / mean_pair)
                    ctrl_signed.append(100.0 * (a2_rec["best_post_ramp"] - a_rec["best_post_ramp"]) / a_rec["best_post_ramp"])
                    mm_pair = 0.5 * (a_rec["mean_post_ramp"] + a2_rec["mean_post_ramp"])
                    ctrl_mean_gaps.append(100.0 * abs(a2_rec["mean_post_ramp"] - a_rec["mean_post_ramp"]) / mm_pair)
                ctrl_summaries.append({
                    "pair": [a_lbl, a2_lbl],
                    "abs_gap_pct_per_group": [round(x, 3) for x in ctrl_gaps],
                    "signed_pct_per_group": [round(x, 3) for x in ctrl_signed],
                    "median_abs_gap_pct": round(statistics.median(ctrl_gaps), 3),
                    "max_abs_gap_pct": round(max(ctrl_gaps), 3),
                    "over_2pct_count": sum(1 for x in ctrl_gaps if x > 2.0),
                    "mean_window_median_abs_gap_pct": round(statistics.median(ctrl_mean_gaps), 3),
                    "total_groups": len(ctrl_gaps),
                })
            size_summary["same_binary_control"] = ctrl_summaries[0]
            if len(ctrl_summaries) > 1:
                size_summary["same_binary_controls"] = ctrl_summaries

        if args.compare_pair:
            base_lbl, cand_lbl = args.compare_pair
            paired_best = []
            paired_mean = []
            for g_idx in range(1, args.groups + 1):
                b_rec = next(r for r in records if r["group"] == g_idx and r["size"] == size and r["variant"] == base_lbl)
                c_rec = next(r for r in records if r["group"] == g_idx and r["size"] == size and r["variant"] == cand_lbl)
                paired_best.append(100.0 * (c_rec["best_post_ramp"] - b_rec["best_post_ramp"]) / b_rec["best_post_ramp"])
                paired_mean.append(100.0 * (c_rec["mean_post_ramp"] - b_rec["mean_post_ramp"]) / b_rec["mean_post_ramp"])
            med_b = size_summary["variants"][base_lbl]["best_median"]
            med_c = size_summary["variants"][cand_lbl]["best_median"]
            size_summary["comparison"] = {
                "base": base_lbl,
                "candidate": cand_lbl,
                "delta_of_medians_best_pct": round(100.0 * (med_c - med_b) / med_b, 3),
                "paired_best_pct_per_group": [round(x, 3) for x in paired_best],
                "median_paired_best_pct": round(statistics.median(paired_best), 3),
                "min_paired_best_pct": round(min(paired_best), 3),
                "max_paired_best_pct": round(max(paired_best), 3),
                "paired_mean_pct_per_group": [round(x, 3) for x in paired_mean],
                "median_paired_mean_pct": round(statistics.median(paired_mean), 3),
                "uncertainty_best": paired_uncertainty(paired_best),
                "uncertainty_mean": paired_uncertainty(paired_mean),
            }

        if args.compare_groups:
            base_lbls = [x.strip() for x in args.compare_groups[0].split(",") if x.strip()]
            cand_lbls = [x.strip() for x in args.compare_groups[1].split(",") if x.strip()]
            block_best = []
            block_mean = []
            block_freq_adj = []
            for g_idx in range(1, args.groups + 1):
                b_recs = [r for r in records if r["group"] == g_idx and r["size"] == size and r["variant"] in base_lbls]
                c_recs = [r for r in records if r["group"] == g_idx and r["size"] == size and r["variant"] in cand_lbls]
                b_best = statistics.fmean(r["best_post_ramp"] for r in b_recs)
                c_best = statistics.fmean(r["best_post_ramp"] for r in c_recs)
                b_mean = statistics.fmean(r["mean_post_ramp"] for r in b_recs)
                c_mean = statistics.fmean(r["mean_post_ramp"] for r in c_recs)
                block_best.append(100.0 * (c_best - b_best) / b_best)
                block_mean.append(100.0 * (c_mean - b_mean) / b_mean)
                if all(r["server_freq_mhz_mean"] for r in b_recs + c_recs):
                    b_norm = statistics.fmean(r["best_post_ramp"] / r["server_freq_mhz_mean"] for r in b_recs)
                    c_norm = statistics.fmean(r["best_post_ramp"] / r["server_freq_mhz_mean"] for r in c_recs)
                    block_freq_adj.append(100.0 * (c_norm - b_norm) / b_norm)
            size_summary["block_comparison"] = {
                "base_group": base_lbls,
                "candidate_group": cand_lbls,
                "paired_best_pct_per_block": [round(x, 3) for x in block_best],
                "paired_mean_pct_per_block": [round(x, 3) for x in block_mean],
                "uncertainty_best": paired_uncertainty(block_best),
                "uncertainty_mean": paired_uncertainty(block_mean),
                "uncertainty_freq_adjusted_best": paired_uncertainty(block_freq_adj) if block_freq_adj else None,
            }

        summary["by_size"][str(size)] = size_summary

    report = {
        "meta_start": start_meta,
        "meta_end": end_meta,
        "config": {
            "sizes": args.sizes,
            "groups": args.groups,
            "order_mode": args.order_mode,
            "size_outer": args.size_outer,
            "dur": args.dur,
            "min_windows": args.min_windows,
            "max_incomplete_retries": args.max_incomplete_retries,
            "conns": args.conns,
            "server_cpu": args.server_cpu,
            "client_cpu": args.client_cpu,
            "ssl": args.ssl,
            "variants": labels,
            "verified_echo": verified,
        },
        "summary": summary,
        "invalid_records": invalid_records,
        "records": records,
    }

    if args.out_csv:
        csv_path = Path(args.out_csv)
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "run", "group", "pos_in_group", "group_order", "variant", "size",
            "conns", "ssl", "server_cpu", "client_cpu", "dur_s", "utc",
            "elapsed_s", "steal_pct", "load_1m_before", "load_1m_after",
            "server_cpu_busy_pct", "server_sibling_busy_pct",
            "client_cpu_busy_pct", "client_sibling_busy_pct",
            "server_freq_mhz_mean", "server_freq_mhz_min",
            "client_freq_mhz_mean", "client_freq_mhz_min",
            "ramp_window", "best_post_ramp",
            "median_post_ramp", "mean_post_ramp", "windows",
        ]
        with csv_path.open("w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in records:
                row = {k: r[k] for k in fieldnames if k != "windows"}
                row["windows"] = ";".join(f"{w:.2f}" for w in r["windows"])
                writer.writerow(row)

    if args.out_json:
        json_path = Path(args.out_json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report, indent=2) + "\n")

    print("\n=== SUMMARY ===")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
