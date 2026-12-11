"""
dashboard.py  -  Colorama terminal SOC dashboard.

Works without colorama (prints plain text), so the engine never depends on it.
"""
from __future__ import annotations

import sys
from datetime import datetime

try:
    import colorama
    from colorama import Back, Fore, Style
    if hasattr(colorama, "just_fix_windows_console"):
        colorama.just_fix_windows_console()
    else:
        colorama.init()
    COLOR = True
except ImportError:  # pragma: no cover
    COLOR = False

    class _Blank:
        def __getattr__(self, _):
            return ""
    Fore = Style = Back = _Blank()

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

WIDTH = 96
SEVERITY_STYLE = {
    "CRITICAL": Back.RED + Fore.WHITE + Style.BRIGHT,
    "HIGH": Fore.RED + Style.BRIGHT,
    "MEDIUM": Fore.YELLOW + Style.BRIGHT,
    "LOW": Fore.CYAN,
}


def _c(text, style):
    return f"{style}{text}{Style.RESET_ALL}" if COLOR else text


def now():
    return datetime.now().strftime("%H:%M:%S")


def banner(routers, created):
    line = "=" * WIDTH
    print(_c(line, Fore.BLUE + Style.BRIGHT))
    print(_c("  ROUTEGUARD SOC  |  Routing-Plane Threat Detection  |  RIPv2 Enterprise Lab",
             Fore.WHITE + Style.BRIGHT))
    print(_c(f"  Baseline: {len(routers)} routers ({', '.join(routers)})  |  captured {created}", Fore.BLUE))
    print(_c(line, Fore.BLUE + Style.BRIGHT))


def section(title):
    print()
    print(_c(f"--- {title} " + "-" * max(0, WIDTH - len(title) - 5), Fore.MAGENTA + Style.BRIGHT))


def info(msg):
    print(f"{_c(now(), Style.DIM)}  {_c('[*]', Fore.BLUE + Style.BRIGHT)} {msg}")


def router_status(router, source, n_findings, latency_ms):
    if n_findings == 0:
        state = _c(" SECURE ", Back.GREEN + Fore.BLACK + Style.BRIGHT)
    else:
        state = _c(f" {n_findings} THREAT{'S' if n_findings > 1 else ''} ", Back.RED + Fore.WHITE + Style.BRIGHT)
    print(f"{_c(now(), Style.DIM)}  {state} {_c(router, Style.BRIGHT):<10} "
          f"{source:<34} {_c(f'{latency_ms:6.2f} ms', Style.DIM)}")


def alert(ticket, show_cef=True):
    sev = ticket["severity"]
    tag = _c(f" {sev:<8} ", SEVERITY_STYLE.get(sev, ""))
    print(f"{_c(now(), Style.DIM)}  {tag} {_c(ticket['attack_type'], Style.BRIGHT)} "
          f"on {ticket['router']}  prefix {_c(ticket['prefix'], Fore.WHITE + Style.BRIGHT)}  [{ticket['ticket_id']}]")
    print(f"            {ticket['description']}")
    print(f"            {_c('indicators:', Style.DIM)} {', '.join(ticket['indicators'])}")
    for action in ticket["recommended_actions"]:
        print(f"            {_c('->', Fore.GREEN)} {action}")
    if show_cef:
        print(f"            {_c('CEF', Fore.CYAN)} {_c(ticket['cef'], Style.DIM)}")


def remediation(router, commands):
    if not commands:
        return
    print(f"            {_c(f'Generated IOS remediation for {router}:', Fore.GREEN + Style.BRIGHT)}")
    for cmd in commands:
        print(f"              {_c(cmd, Fore.GREEN)}")


def summary(stats, log_paths):
    section("SESSION SUMMARY")
    total = sum(stats["by_severity"].values())
    print(f"  Captures analysed : {stats['captures']}")
    print(f"  Incidents raised  : {total}   " + "  ".join(
        _c(f"{k}={v}", SEVERITY_STYLE.get(k, "")) for k, v in stats["by_severity"].items() if v))
    if stats["latencies"]:
        lat = stats["latencies"]
        print(f"  Detection latency : avg {sum(lat) / len(lat):.3f} ms   max {max(lat):.3f} ms")
    for p in log_paths:
        print(f"  Log written       : {p}")
