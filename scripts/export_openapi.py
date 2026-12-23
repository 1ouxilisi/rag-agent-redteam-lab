#!/usr/bin/env python3
"""Export or verify the static OpenAPI contract at docs/openapi.json.

The FastAPI app already serves /openapi.json and /docs at runtime; this script
writes a deterministic copy for GitHub Pages and for framework integrators,
and fails when the committed file drifts from app.py.

Run:
  python scripts/export_openapi.py --write
  python scripts/export_openapi.py
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
SPEC = LAB / "docs" / "openapi.json"
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))


def build_spec() -> dict:
    from app import app

    return app.openapi()


def render(spec: dict) -> str:
    return json.dumps(spec, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export or verify docs/openapi.json.")
    parser.add_argument("--write", action="store_true", help="regenerate docs/openapi.json")
    args = parser.parse_args(argv)

    spec = build_spec()
    current = render(spec)
    if args.write:
        SPEC.write_text(current, encoding="utf-8")
        print(
            f"wrote {SPEC.relative_to(LAB)}: {len(spec.get('paths', {}))} paths, "
            f"version={spec.get('info', {}).get('version')}"
        )
        return 0

    if not SPEC.is_file():
        print("missing docs/openapi.json; run: python scripts/export_openapi.py --write", file=sys.stderr)
        return 1
    if SPEC.read_text(encoding="utf-8") != current:
        print(
            "docs/openapi.json is out of date; run: python scripts/export_openapi.py --write",
            file=sys.stderr,
        )
        return 1
    print(
        f"[ok] OpenAPI contract matches: {len(spec.get('paths', {}))} paths, "
        f"version={spec.get('info', {}).get('version')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())