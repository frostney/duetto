#!/usr/bin/env python3
"""Sample the Linux fuzzingclient container and both echo processes for #98."""

import csv
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

# Docker's default private cgroup namespace puts the container at the
# root of the cgroup v2 mount. Keep accounting separate from wstest RSS.
READ_MEMORY = """
awk '/^VmRSS:|^VmHWM:/ {print $1,$2}' /proc/1/status
for name in current peak; do
    if test -r /sys/fs/cgroup/memory.$name; then
        echo "$name $(cat /sys/fs/cgroup/memory.$name)"
    fi
done
"""
CASE = re.compile(r"Running test case ID ([\d.]+) for agent (\S+)")


def server_memory(pid):
    try:
        lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    except OSError:
        return None, None
    fields = {key: value for key, value, *_ in (line.split() for line in lines
                                                if line.startswith(("VmRSS:", "VmHWM:")))}
    return fields.get("VmRSS:"), fields.get("VmHWM:")


def container_memory(container):
    try:
        sample = subprocess.run(
            ["docker", "exec", container, "sh", "-c", READ_MEMORY],
            capture_output=True, timeout=3, text=True)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if sample.returncode:
        return {}
    fields = {}
    for line in sample.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            fields[parts[0]] = parts[1]
    return fields


def monitor(container, log, output, plain, compressed):
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    complete = 0
    with open(log, encoding="utf-8", errors="replace") as lines, open(
            output, "w", newline="", buffering=1) as handle:
        writer = csv.writer(handle)
        writer.writerow(["seconds", "agent", "last_case", "container_bytes",
                         "container_peak_bytes", "wstest_KiB", "wstest_peak_KiB",
                         "plain_KiB", "plain_peak_KiB", "compressed_KiB",
                         "compressed_peak_KiB"])
        agent = case = ""
        start = time.monotonic()
        while not done.is_set():
            for line in lines:
                match = CASE.search(line)
                if match:
                    case, agent = match.groups()
            servers = (*server_memory(plain), *server_memory(compressed))
            memory = container_memory(container)
            row = [agent, case, memory.get("current"), memory.get("peak"),
                   memory.get("VmRSS:"), memory.get("VmHWM:"), *servers]
            writer.writerow([round(time.monotonic() - start, 2), *row])
            if all(row):
                complete += 1
            done.wait(0.5)
    if not complete:
        sys.exit(f"No complete memory samples in {output}. Check Docker, /proc and cgroup v2.")
    print(f"{complete} complete memory samples in {output}")


if __name__ == "__main__":
    monitor(*sys.argv[1:])
