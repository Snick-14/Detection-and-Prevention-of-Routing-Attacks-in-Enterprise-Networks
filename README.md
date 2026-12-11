# RouteGuard — Detection & Prevention of Routing Attacks in Enterprise Networks

> A RIPv2 security testbed with a Python anomaly-detection engine, SIEM-style
> alerting, automated Cisco IOS hardening, and an interactive SOC dashboard.

RouteGuard detects and neutralises **routing-plane attacks** on an enterprise
network. Routing protocols such as RIPv2 trust any update on a connected
segment, so a rogue router can hijack, poison or sinkhole traffic invisibly —
below where firewalls and antivirus ever look. RouteGuard compares each
router's live routing table against a trusted **golden baseline**, raises
explainable alerts in under a millisecond, and auto-generates the Cisco
configuration that blocks the attack.

![RouteGuard SOC dashboard](docs/dashboard.png)

*The interactive SOC dashboard (`frontend/routeguard_soc.html`) detecting a live blackhole attack — routing table, CEF log, and auto-generated Cisco IOS fix.*

![RouteGuard system block diagram](docs/block_diagram.png)

---

## Highlights

- **Three attacks simulated** — blackhole, route poisoning, and spoofed default-route injection, on a 3-site network in Cisco Packet Tracer.
- **Rule-based detection engine** — baseline comparison with explainable indicators (metric drift, route flap, untrusted neighbour, default-route injection).
- **SIEM-ready alerting** — ArcSight **CEF** log lines, **JSON** incident tickets, and a colour terminal SOC dashboard.
- **Automated mitigation** — generates ready-to-paste Cisco IOS hardening, with a Packet Tracer profile (ACL-based) and a production profile (MD5 + distribute-lists).
- **Interactive web dashboard** — `frontend/routeguard_soc.html`, a browser SOC console that runs the detection logic live (open it offline, no install).
- **Measured results** — 100% detection rate, 0% false positives, sub-millisecond latency, 40 unit tests.

## Results

| Metric | Result | Target |
|---|---|---|
| Attack detection rate | **100%** | 100% |
| False-positive rate | **0%** | 0% |
| Detection latency (mean) | **< 1 ms** | < 100 ms |
| Flap false alarms on slow change | **0** | 0 |
| Incidents with an auto-generated fix | **all** | all |
| Unit tests | **40 passing** | — |

*Run `python src/metrics.py` to reproduce these on your machine.*

---

## Architecture

```
Simulated RIPv2 network  ──►  Route capture  ──►  Parser  ──►  Detection engine
 (HQ · Branch · DC             (show ip route)                  (vs Golden Baseline)
  + rogue router)                                                      │
                                                     ┌────────────────┴────────────────┐
                                                     ▼                                  ▼
                                               Alerting                           Mitigation
                                      (CEF · JSON · dashboard)             (auto Cisco IOS hardening)
                                                     │                                  │
                                                     └──────────  applied back to the routers  ◄┘
```

## The three attacks

| Attack | Mechanism | Impact |
|---|---|---|
| **Blackhole** | Advertise a subnet at a lower metric, win the route, then drop the traffic into Null0 | Silent denial of service |
| **Route poisoning** | Advertise a route as unreachable (metric 16) or flap it repeatedly | Lost reachability, instability |
| **Spoofed default route** | Inject a rogue `0.0.0.0/0` default route | All outbound traffic intercepted |

## Detection criteria

| Finding | Trigger | Severity |
|---|---|---|
| `BLACKHOLE` | Known prefix now has a lower metric than baseline | Critical / High |
| `ROUTE_POISONING` | Metric ≥ 16, route withdrawn, or ≥ 3 changes in 30 s | High / Medium |
| `SPOOFED_ROUTE` | Unknown prefix, default route, or route from an untrusted neighbour | Critical / High |
| `ROUTE_DIVERSION` | Known prefix moved to a different trusted next hop | Medium |
| `METRIC_DRIFT` | Metric increased but still reachable | Low |

---

## Quick start

```bash
# 1. Install the one dependency (used by the SOC dashboard)
pip install -r requirements.txt

# 2. Build the golden baseline from the sample captures
python src/build_baseline.py

# 3. Run the SOC dashboard demo (all three attacks, one by one)
python src/cli.py --demo

# 4. Scan captured attack tables
python src/detect.py data/baseline/R1-HQ.txt

# 5. Generate hardening configs (Packet Tracer profile)
python src/mitigate.py                      # or: --profile ios --key <KEY>

# 6. Measure detection accuracy and latency
python src/metrics.py

# 7. Run the test suite
python -m unittest discover -s tests -v
```

### Web dashboard

Open **`frontend/routeguard_soc.html`** in any browser (works offline). Launch
each attack with a button and watch the engine detect it, raise a CEF/JSON
alert, and generate the fix — then flip the **Defense** toggle to see the same
attack blocked. Keyboard: `1`/`2`/`3` launch attacks, `D` toggles defense,
`R` resets.

---

## Project structure

```
routeguard/
├── src/
│   ├── route_parser.py     # parse 'show ip route' into structured routes
│   ├── build_baseline.py   # build the golden baseline (known-good reference)
│   ├── detector.py         # anomaly detection engine
│   ├── detect.py           # CLI: analyse a capture
│   ├── alerting.py         # CEF log lines + JSON incident tickets
│   ├── dashboard.py        # colour terminal SOC dashboard
│   ├── cli.py              # SOC console (--demo / --scan / --watch)
│   ├── mitigation.py       # hardening-config generator (PT + IOS profiles)
│   ├── mitigate.py         # CLI: write per-router hardening configs
│   ├── metrics.py          # evaluation + performance metrics
│   └── scenarios.py        # demo attack tables
├── tests/                  # 40 unit tests
├── frontend/
│   └── routeguard_soc.html # interactive browser SOC dashboard
├── data/baseline/          # sample captures + golden_baseline.json
├── docs/                   # demo runbooks, report, block diagram
└── requirements.txt
```

## Network topology

Three sites in a linear chain, with a rogue router on the HQ LAN:

| Device | Interface | IP / mask | Role |
|---|---|---|---|
| R1-HQ | G0/0 | 10.0.1.1 /24 | HQ LAN (monitored) |
| R1-HQ | G0/1 | 172.16.12.1 /30 | Link to Branch |
| R2-BR | G0/0 / G0/1 / G0/2 | 10.0.2.1 /24 · 172.16.12.2 · 172.16.23.1 | Branch |
| R3-DC | G0/0 / G0/1 | 10.0.3.1 /24 · 172.16.23.2 | Data Centre |
| R-ATTACKER | G0/0 | 10.0.1.254 /24 | Rogue router on HQ LAN |

The Data Centre is two hops from HQ, so the one-hop rogue router can undercut
the legitimate route — which is what makes the blackhole demonstrable.

## Tech stack

Python 3.10 · Cisco Packet Tracer 8.x · Cisco IOS 15.x (RIPv2, ACLs, key chains) ·
CEF / JSON · HTML/CSS/JS (dashboard) · unittest

## Notes

Packet Tracer has no external API, so the detection engine ingests captured
`show ip route` output. Packet Tracer also lacks RIP MD5 authentication and
distribute-lists, so the deployed defense uses equivalent UDP-520 ACL
filtering; the stronger MD5 design is generated for real routers via
`--profile ios`. The 100% figure is on this evaluation set and topology, not a
universal guarantee.

## License

MIT — see [LICENSE](LICENSE).
