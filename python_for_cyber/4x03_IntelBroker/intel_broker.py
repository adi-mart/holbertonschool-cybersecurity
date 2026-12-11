#!/usr/bin/env python3
import argparse
import asyncio
import sys
import xml.etree.ElementTree as ET

from models import TargetDossier
from utils import set_verbose


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a threat-intelligence dossier for an IP address."
    )
    parser.add_argument("ip", help="IP address to investigate")
    parser.add_argument(
        "-o", "--output",
        help="path of the JSON report to write (e.g. report.json)"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="print status messages while the tool is running"
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    set_verbose(args.verbose)
    dossier = TargetDossier(args.ip)

    try:
        asyncio.run(dossier.collect())
    except (RuntimeError, ET.ParseError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(dossier.summary())

    if args.output:
        try:
            dossier.save_json(args.output)
        except OSError as error:
            print(f"Error: cannot write {args.output}: {error}",
                  file=sys.stderr)
            return 1
        print("[SUCCESS] Report generated.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
