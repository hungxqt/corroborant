#!/usr/bin/env python3
"""Canonical SemVer release-channel classification contract (ADR 0009).

Matches `xtask/src/release_check.rs` and `arch/release-channel-vectors.json`.
Never uses substring matching (e.g., `'-' in tag`) to decide signing policy.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import re
import sys
from typing import Any

# Strict SemVer 2.0.0 tag grammar with required leading `v`.
SEMVER_TAG_RE = re.compile(
    r"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
NON_NEG_INT_RE = re.compile(r"^(?:0|[1-9]\d*)$")

SUPPORTED_PRERELEASE_CHANNELS = frozenset({"alpha", "beta", "rc"})


@dataclass(frozen=True)
class ReleaseClassification:
    tag: str
    version: str
    channel: str
    is_prerelease: bool
    allows_preview_signing: bool
    requires_production_signing: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "version": self.version,
            "channel": self.channel,
            "is_prerelease": self.is_prerelease,
            "allows_preview_signing": self.allows_preview_signing,
            "requires_production_signing": self.requires_production_signing,
        }


def classify_release_tag(tag: str) -> ReleaseClassification:
    """Parse and classify a release tag, failing closed on invalid or unknown channels."""
    if not isinstance(tag, str) or not tag:
        raise ValueError(f"invalid release tag {tag!r}: empty tag")
    match = SEMVER_TAG_RE.match(tag)
    if not match:
        raise ValueError(
            f"invalid SemVer release tag {tag!r}: expected vMAJOR.MINOR.PATCH[-(alpha|beta|rc).N][+build]"
        )
    pre = match.group(4)
    version = tag[1:]
    if pre is None:
        return ReleaseClassification(
            tag=tag,
            version=version,
            channel="stable",
            is_prerelease=False,
            allows_preview_signing=False,
            requires_production_signing=True,
        )
    parts = pre.split(".")
    if len(parts) != 2:
        raise ValueError(f"unsupported prerelease channel in tag {tag!r}: expected <channel>.<N>")
    channel, num = parts
    if channel not in SUPPORTED_PRERELEASE_CHANNELS:
        raise ValueError(f"unknown release channel {channel!r} in tag {tag!r}")
    if not NON_NEG_INT_RE.match(num):
        raise ValueError(f"invalid numeric prerelease identifier {num!r} in tag {tag!r}")
    # ADR 0009: Release Candidate enforces the same signing rules as stable.
    requires_prod = channel == "rc"
    return ReleaseClassification(
        tag=tag,
        version=version,
        channel=channel,
        is_prerelease=True,
        allows_preview_signing=not requires_prod,
        requires_production_signing=requires_prod,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Classify a Corroborant SemVer release tag")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_cls = sub.add_parser("classify", help="Print JSON release classification")
    p_cls.add_argument("--tag", required=True)
    args = parser.parse_args(argv)

    try:
        info = classify_release_tag(args.tag)
    except ValueError as exc:
        print(f"::error::release_policy: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
