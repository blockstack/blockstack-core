#!/usr/bin/env python3
# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the cross-version CI matrices.

Default mode selects published, stable release archives according to the
checked-in policy; `--scenarios` selects the `t_cross`-tagged scenario tests.
"""
import json
from pathlib import Path
import re
import sys


def release_key(tag):
    """Numeric version components of a tag, e.g. "4.0.7" -> (4, 0, 7)."""
    return tuple(int(part) for part in re.findall(r"\d+", tag))


def baseline_matrix(releases, policy, override=""):
    """Fail closed when the required baseline or its shipped archive is missing."""
    # Releases older than min_release cannot run the scenarios' epoch schedule.
    minimum = release_key(policy["min_release"])
    tags = []
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        assets = {a["name"] for a in release["assets"]}
        tag = release["tag_name"]
        # Only plain dotted-number tags: `release_key` cannot order prefixed
        # (`signer-...`) or suffixed (`-rc1`) tags against them.
        if not re.fullmatch(r"\d+(\.\d+)+", tag):
            continue
        if release_key(tag) < minimum:
            continue
        if "linux-glibc-x64.zip" in assets and tag not in tags:
            tags.append(tag)
    # Rank by version, not publication date: a hotfix for an older line
    # published after a newer release must not become the latest baseline.
    tags.sort(key=release_key, reverse=True)
    if override:
        if override not in tags:
            raise ValueError(f"Explicit baseline is not a published stable release at or above {policy['min_release']} with a Linux archive")
        return [{"version": override, "required": True}]
    result = []
    for row in policy["baselines"]:
        if row["rank"] >= len(tags):
            if row["required"]:
                raise ValueError("Required release baseline is unavailable")
            continue
        result.append({"version": tags[row["rank"]], "required": row["required"]})
    if not result:
        raise ValueError("No release baselines selected")
    return result


def scenario_matrix(nextest):
    """Select stacks-node tests tagged `t_cross`, which must all be ignored,
    keeping Pinny's exact test paths and giving artifacts safe names (the bare
    test fn name)."""
    cases = nextest["rust-suites"]["stacks-node::bin/stacks-node"]["testcases"]
    rows = []
    for name, case in cases.items():
        if re.search(r":t::(?:.*::)?t_cross::", name):
            # Without `#[ignore]` the scenario would run in the ordinary test
            # jobs, which have no baseline binaries, and drop out of this matrix.
            if not case["ignored"]:
                raise ValueError(f"Cross-version scenario is not #[ignore]d: {name}")
            identifier = name.split("::t::", 1)[0].split("::")[-1]
            if any(row["id"] == identifier for row in rows):
                raise ValueError(f"Duplicate cross-version scenario id: {identifier}")
            rows.append({"name": name, "id": identifier})
    if not rows:
        raise ValueError("No tests tagged t_cross were selected")
    return rows


if __name__ == "__main__":
    if sys.argv[1] == "--scenarios":
        result = scenario_matrix(json.loads(Path(sys.argv[2]).read_text()))
        output = "tests"
    else:
        policy = json.loads((Path(__file__).parent.parent / "cross-version/policy.json").read_text())
        result = baseline_matrix(json.loads(Path(sys.argv[1]).read_text()), policy, sys.argv[2])
        output = "versions"
    print(output + "=" + json.dumps(result, separators=(",", ":")))
