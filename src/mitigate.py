"""
mitigate.py  -  Generate ready-to-paste IOS hardening configs.

Usage (from the project root):
    python src/mitigate.py                          # Packet Tracer profile (default)
    python src/mitigate.py --profile ios --key MyLabKey2026   # real IOS: MD5 + distribute-lists
    python src/mitigate.py --router R1-HQ
    python src/mitigate.py --no-filter

Writes output/<ROUTER>_hardening.txt - paste each into that router's CLI.
"""
from __future__ import annotations

import argparse
import json
import secrets
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mitigation import DEFAULT_PROFILE, PROFILES, BaselineError, hardening_config, validate_key  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = PROJECT_ROOT / "data" / "baseline" / "golden_baseline.json"
DEFAULT_OUT = PROJECT_ROOT / "output"


def random_key(n=16):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate IOS hardening configs from the baseline.")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--profile", choices=PROFILES, default=DEFAULT_PROFILE)
    ap.add_argument("--key")
    ap.add_argument("--router", action="append")
    ap.add_argument("--no-filter", action="store_true")
    args = ap.parse_args()

    if not args.baseline.exists():
        print(f"Baseline not found: {args.baseline}  (run python src/build_baseline.py first)")
        return 2
    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))

    key = None
    if args.profile == "ios":
        if args.router and not args.key:
            print("When generating for selected routers, pass --key so it matches the others.")
            return 2
        key = args.key or random_key()
        try:
            validate_key(key)
        except ValueError as e:
            print(e)
            return 2

    routers = args.router or sorted(baseline["routers"])
    args.out.mkdir(parents=True, exist_ok=True)
    print(f"Profile: {args.profile}")
    for router in routers:
        try:
            cfg = hardening_config(router, baseline, key, filtering=not args.no_filter, profile=args.profile)
        except BaselineError as e:
            print(e)
            return 2
        path = args.out / f"{router}_hardening.txt"
        path.write_text(cfg, encoding="utf-8")
        n = sum(1 for line in cfg.splitlines() if line.strip() and not line.startswith("!"))
        print(f"  wrote {path}  ({n} commands)")

    if key:
        print(f"\nShared RIP MD5 key: {key}")
        print("Apply to ALL routers within ~3 minutes (RIP's 180 s invalid timer).")
    else:
        print("\nApply each file to its router. Verify with: show access-lists  /  show ip route")
    return 0


if __name__ == "__main__":
    sys.exit(main())
