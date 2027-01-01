from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .bicep import BicepError, parse
from .grok import GrokError, review, settings_from
from .report import Result, as_json, as_sarif, as_text
from .rules import SEVERITIES, run_rules


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="reviewer", description="Review Bicep files for security, reliability and cost."
    )
    parser.add_argument("paths", nargs="+", type=Path, help="Bicep files or folders")
    parser.add_argument("--ai", action="store_true", help="add a Grok review (sends the files to the AI)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fail-on", choices=(*SEVERITIES, "never"), default="high",
                        help="exit with 1 at this severity or above (default: high)")
    args = parser.parse_args(argv)

    files: list[Path] = []
    for path in args.paths:
        if not path.exists():
            parser.error(f"{path} does not exist")
        files += sorted(path.rglob("*.bicep")) if path.is_dir() else [path]
    if not files:
        parser.error("no .bicep files found")

    try:
        settings = settings_from(os.environ) if args.ai else None
    except GrokError as error:
        parser.error(str(error))

    results, broken = [], False
    for path in dict.fromkeys(files):
        try:
            file = parse(path.read_text(encoding="utf-8-sig"), path.as_posix())
        except (BicepError, OSError, UnicodeDecodeError) as error:
            print(f"Could not read {path}: {error}", file=sys.stderr)
            broken = True
            continue
        result = Result(file.path, run_rules(file))
        if settings:
            try:
                result.summary, extra, result.dropped = review(file, result.findings, settings)
                result.findings += extra
            except GrokError as error:
                print(f"AI review of {path} failed: {error}", file=sys.stderr)
                broken = True
        results.append(result)

    print({"text": as_text, "json": as_json, "sarif": as_sarif}[args.format](results))
    if broken:
        return 2
    if args.fail_on == "never":
        return 0
    limit = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f.severity) >= limit for r in results for f in r.findings))


if __name__ == "__main__":
    sys.exit(main())
