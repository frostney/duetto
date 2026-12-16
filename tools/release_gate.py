#!/usr/bin/env python3
"""Check the main push for a release commit. Optionally create its local tag."""

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib

PLATFORMS = (
    "x86_64-linux", "aarch64-linux", "x86_64-darwin", "aarch64-darwin",
    "x86_64-win64", "i386-win32",
)
TEST_STEPS = {
    "lwpt install --frozen (verify lockfile + committed modules)",
    "lwpt build (all programs)",
    "lwpt test (co-located unit suites)",
    "wsinterop (live-socket battery, own client vs own server)",
    "crosscheck vs python websockets (reference implementation)",
}
REQUIRED = {
    **{f"test ({target})": TEST_STEPS for target in PLATFORMS},
    "test (x86_64-linux)": TEST_STEPS | {
        "lwpt format --check (one runner)",
        "lwpt agents --check (one runner)",
        "lwpt health (complexity ceilings, one runner)",
        "lwpt duplication (clone ceiling, one runner)",
    },
    "autobahn": {
        "lwpt install + build (wsecho + wsautobahn)",
        "Autobahn fuzzingclient vs wsecho (server under test)",
        "Autobahn fuzzingserver vs wsautobahn (client under test)",
    },
    "autobahn-macos": {
        "Build wsecho",
        "Autobahn fuzzingclient vs wsecho (native, both agents)",
    },
}


def completed(item):
    return item.get("status") == "completed" and item.get("conclusion") == "success"


def verify(sha, get):
    runs = get("actions/workflows/ci.yml/runs?event=push&branch=main"
               f"&head_sha={sha}&per_page=1")["workflow_runs"]
    if not runs:
        raise ValueError(f"no main push CI run for {sha}")
    run = runs[0]
    if (run["head_sha"] != sha or run["head_branch"] != "main"
            or run["event"] != "push" or not completed(run)):
        raise ValueError(f"main push CI for {sha} has not passed")

    # The latest jobs include successful legs retained by a failed-jobs rerun.
    data = get(f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100")
    jobs = data["jobs"]
    if len(jobs) != data["total_count"]:
        raise ValueError("incomplete CI job list")
    remaining = set(REQUIRED)
    for job in jobs:
        name = job["name"]
        if (job["head_sha"] != sha or job["run_id"] != run["id"]
                or not completed(job)):
            raise ValueError(f"{name} has no successful result for {sha}")
        if name in REQUIRED:
            remaining.remove(name)
            missing = REQUIRED[name] - {s["name"] for s in job["steps"] if completed(s)}
            if missing:
                raise ValueError(f"{name} missing successful steps {sorted(missing)}")
    if remaining:
        raise ValueError(f"missing CI jobs {sorted(remaining)}")
    return run["html_url"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha", help="full commit SHA of the merged release PR")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tag", help="also create this annotated tag locally")
    mode.add_argument("--check-version", help="verify a published tag without writing")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.sha):
        parser.error("expected a full commit SHA")
    repo = os.getenv("GITHUB_REPOSITORY") or subprocess.check_output(
        ["gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
        text=True).strip()

    def get(path):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}"]))

    url = verify(args.sha, get)
    print(f"Verified main push CI for {args.sha} at {url}")
    version = args.tag if args.tag is not None else args.check_version
    if version is not None:
        if not version:
            raise ValueError("version must not be empty")
        manifest = subprocess.check_output(["git", "show", f"{args.sha}:lwpt.toml"], text=True)
        if tomllib.loads(manifest)["package"]["version"] != version:
            raise ValueError("tag does not match the merged manifest")
    if args.tag:
        subprocess.run(["git", "tag", "-a", args.tag, args.sha, "-m", args.tag], check=True)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release blocked: {error}")
