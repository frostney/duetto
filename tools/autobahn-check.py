#!/usr/bin/env python3
"""Check complete Autobahn 25.10.1 reports against the pinned agent and case sets."""

import argparse
import json
import sys
from collections import Counter

# Each prefix has consecutive suffixes starting at 1. Update with the suite pin.
LAST_CASE = {
    "1.1": 8, "1.2": 8, "2": 11, "3": 7, "4.1": 5, "4.2": 5, "5": 20,
    "6.1": 3, "6.2": 4, "6.3": 2, "6.4": 4, "6.5": 5, "6.6": 11, "6.7": 4,
    "6.8": 2, "6.9": 4, "6.10": 3, "6.11": 5, "6.12": 8, "6.13": 5,
    "6.14": 10, "6.15": 1, "6.16": 3, "6.17": 5, "6.18": 5, "6.19": 5,
    "6.20": 7, "6.21": 8, "6.22": 34, "6.23": 7, "7.1": 6, "7.3": 6,
    "7.5": 1, "7.7": 13, "7.9": 9, "7.13": 2, "9.1": 6, "9.2": 6,
    "9.3": 9, "9.4": 9, "9.5": 6, "9.6": 6, "9.7": 6, "9.8": 6, "10.1": 1,
    **{f"12.{i}": 18 for i in range(1, 6)},
    **{f"13.{i}": 18 for i in range(1, 8)},
}
CASES = {f"{group}.{n}" for group, last in LAST_CASE.items() for n in range(1, last + 1)}
INFORMATIONAL = {"7.1.6", "7.13.1", "7.13.2"}
# The value indicates whether this agent negotiates permessage-deflate.
AGENTS = {
    "client": {"duetto": False, "duetto-deflate": True},
    "server": {"duetto": True, "duetto-nodeflate": False},
    "server-macos": {"duetto-macos": True, "duetto-macos-nodeflate": False},
}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def combine(direction, parts):
    """Require both agents in every part and a disjoint, exhaustive union."""
    result = {agent: {} for agent in AGENTS[direction]}
    for part in parts:
        if not isinstance(part, dict) or part.keys() != result.keys():
            raise ValueError(f"expected agents {sorted(result)} in each report")
        for agent, cases in part.items():
            if not isinstance(cases, dict) or not cases:
                raise ValueError(f"{agent}: empty or invalid case list")
            overlap = cases.keys() & result[agent].keys()
            if overlap:
                raise ValueError(f"{agent}: duplicate case {min(overlap)}")
            result[agent].update(cases)
    for agent, cases in result.items():
        if cases.keys() != CASES:
            raise ValueError(f"{agent}: missing {sorted(CASES - cases.keys())[:10]}, "
                             f"unexpected {sorted(cases.keys() - CASES)[:10]}")
    return result


def accepted(direction, agent, case, behavior, close):
    if case in INFORMATIONAL:
        return (behavior, close) == ("INFORMATIONAL", "INFORMATIONAL")
    if close != "OK":
        return False
    if case.startswith(("12.", "13.")) and not AGENTS[direction][agent]:
        return behavior == "UNIMPLEMENTED"
    return behavior == "OK" or (direction != "client" and behavior == "NON-STRICT")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--direction", choices=AGENTS, required=True)
    parser.add_argument("indexes", nargs="+", help="disjoint index.json files")
    args = parser.parse_args()
    parts = []
    for path in args.indexes:
        with open(path, encoding="utf-8") as handle:
            parts.append(json.load(handle, object_pairs_hook=unique))
    index = combine(args.direction, parts)

    failures = 0
    tally = Counter()
    for agent, cases in sorted(index.items()):
        for case, result in sorted(cases.items()):
            if not isinstance(result, dict):
                raise ValueError(f"{agent} case {case}: expected a result object")
            behavior = result.get("behavior")
            close = result.get("behaviorClose")
            tally[str(behavior)] += 1
            if not accepted(args.direction, agent, case, behavior, close):
                failures += 1
                print(f"FAIL  {agent} case {case}: behavior={behavior} "
                      f"close={close} report={result.get('reportfile', '?')}")
    print(f"direction: {args.direction}  agents: {len(index)}  "
          f"cases: {sum(tally.values())}  by behavior: {dict(sorted(tally.items()))}")
    if failures:
        print(f"{failures} unacceptable case(s)")
        return 1
    print(f"autobahn ({args.direction}): ALL CASES ACCEPTABLE")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        sys.exit(f"Invalid Autobahn report: {error}")
