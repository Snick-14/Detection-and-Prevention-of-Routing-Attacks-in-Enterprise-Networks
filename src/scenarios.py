"""
scenarios.py  -  routing tables used by `cli.py --demo`.

Healthy tables (identical to the golden baseline captures) and the tables
R1-HQ shows under each attack, so the SOC dashboard can be demonstrated
without Packet Tracer running.
"""

HEALTHY = {
    "R1-HQ": """
Gateway of last resort is not set

     10.0.0.0/8 is variably subnetted, 4 subnets, 2 masks
C       10.0.1.0/24 is directly connected, GigabitEthernet0/0
L       10.0.1.1/32 is directly connected, GigabitEthernet0/0
R       10.0.2.0/24 [120/1] via 172.16.12.2, 00:00:05, GigabitEthernet0/1
R       10.0.3.0/24 [120/2] via 172.16.12.2, 00:00:05, GigabitEthernet0/1
     172.16.0.0/16 is variably subnetted, 3 subnets, 2 masks
C       172.16.12.0/30 is directly connected, GigabitEthernet0/1
L       172.16.12.1/32 is directly connected, GigabitEthernet0/1
R       172.16.23.0/30 [120/1] via 172.16.12.2, 00:00:05, GigabitEthernet0/1
""",
    "R2-BR": """
Gateway of last resort is not set

     10.0.0.0/8 is variably subnetted, 4 subnets, 2 masks
R       10.0.1.0/24 [120/1] via 172.16.12.1, 00:00:09, GigabitEthernet0/1
C       10.0.2.0/24 is directly connected, GigabitEthernet0/0
L       10.0.2.1/32 is directly connected, GigabitEthernet0/0
R       10.0.3.0/24 [120/1] via 172.16.23.2, 00:00:04, GigabitEthernet0/2
     172.16.0.0/16 is variably subnetted, 4 subnets, 2 masks
C       172.16.12.0/30 is directly connected, GigabitEthernet0/1
L       172.16.12.2/32 is directly connected, GigabitEthernet0/1
C       172.16.23.0/30 is directly connected, GigabitEthernet0/2
L       172.16.23.1/32 is directly connected, GigabitEthernet0/2
""",
    "R3-DC": """
Gateway of last resort is not set

     10.0.0.0/8 is variably subnetted, 4 subnets, 2 masks
R       10.0.1.0/24 [120/2] via 172.16.23.1, 00:00:03, GigabitEthernet0/1
R       10.0.2.0/24 [120/1] via 172.16.23.1, 00:00:03, GigabitEthernet0/1
C       10.0.3.0/24 is directly connected, GigabitEthernet0/0
L       10.0.3.1/32 is directly connected, GigabitEthernet0/0
     172.16.0.0/16 is variably subnetted, 3 subnets, 2 masks
R       172.16.12.0/30 [120/1] via 172.16.23.1, 00:00:03, GigabitEthernet0/1
C       172.16.23.0/30 is directly connected, GigabitEthernet0/1
L       172.16.23.2/32 is directly connected, GigabitEthernet0/1
""",
}

_R1 = HEALTHY["R1-HQ"]
_DC_ROUTE = "R       10.0.3.0/24 [120/2] via 172.16.12.2, 00:00:05, GigabitEthernet0/1"

R1_BLACKHOLE = _R1.replace(
    _DC_ROUTE, "R       10.0.3.0/24 [120/1] via 10.0.1.254, 00:00:02, GigabitEthernet0/0")
R1_POISONED = _R1.replace(
    _DC_ROUTE, "R       10.0.3.0/24 is possibly down, routing via 172.16.12.2, GigabitEthernet0/1")
R1_DEFAULT_SPOOF = _R1.replace(
    "Gateway of last resort is not set",
    "Gateway of last resort is 10.0.1.254 to network 0.0.0.0",
) + "R*   0.0.0.0/0 [120/1] via 10.0.1.254, 00:00:03, GigabitEthernet0/0\n"

# The demo plays the three attacks ONE BY ONE and automatically clears each
# (the network returns to SECURE) before the next attack begins.
# (title, explanation, [(router, label, table_text, seconds_after_previous), ...])
DEMO = [
    ("BASELINE HEALTH CHECK",
     "All three routers compared with the golden baseline - expect zero alerts.",
     [(r, f"{r} healthy table", t, 0) for r, t in HEALTHY.items()]),
    ("ATTACK 1 of 3 - BLACKHOLE",
     "The rogue router advertises the Data Centre subnet at a lower hop count.",
     [("R1-HQ", "R1-HQ under attack", R1_BLACKHOLE, 10),
      ("R1-HQ", "attack stopped - network restored", _R1, 5)]),
    ("ATTACK 2 of 3 - ROUTE POISONING",
     "The rogue router marks the Data Centre subnet unreachable (metric 16).",
     [("R1-HQ", "R1-HQ under attack", R1_POISONED, 10),
      ("R1-HQ", "attack stopped - network restored", _R1, 5)]),
    ("ATTACK 3 of 3 - SPOOFED DEFAULT ROUTE",
     "The rogue router injects a default route (0.0.0.0/0) to hijack all traffic.",
     [("R1-HQ", "R1-HQ under attack", R1_DEFAULT_SPOOF, 10),
      ("R1-HQ", "attack stopped - network restored", _R1, 5)]),
]
