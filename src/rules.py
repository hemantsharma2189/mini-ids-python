from collections import defaultdict, deque
from time import time

PORTSCAN_PORTS_THRESHOLD = 15
PORTSCAN_WINDOW_SEC = 10

ICMP_FLOOD_THRESHOLD = 25
ICMP_WINDOW_SEC = 5

SYN_FLOOD_THRESHOLD = 40
SYN_WINDOW_SEC = 5

ports_by_src = defaultdict(lambda: deque())
icmp_by_src = defaultdict(lambda: deque())
syn_by_src = defaultdict(lambda: deque())

def _cleanup(q: deque, window_sec: int):
    now = time()
    while q and (now - q[0][0]) > window_sec:
        q.popleft()

def detect_port_scan(src_ip: str, dport: int):
    q = ports_by_src[src_ip]
    q.append((time(), dport))
    _cleanup(q, PORTSCAN_WINDOW_SEC)

    unique_ports = {p for _, p in q}
    if len(unique_ports) >= PORTSCAN_PORTS_THRESHOLD:
        return True, f"Possible PORT SCAN from {src_ip} (unique ports in {PORTSCAN_WINDOW_SEC}s: {len(unique_ports)})"
    return False, ""

def detect_icmp_flood(src_ip: str):
    q = icmp_by_src[src_ip]
    q.append((time(), 1))
    _cleanup(q, ICMP_WINDOW_SEC)

    if len(q) >= ICMP_FLOOD_THRESHOLD:
        return True, f"Possible ICMP FLOOD from {src_ip} (packets in {ICMP_WINDOW_SEC}s: {len(q)})"
    return False, ""

def detect_syn_flood(src_ip: str):
    q = syn_by_src[src_ip]
    q.append((time(), 1))
    _cleanup(q, SYN_WINDOW_SEC)

    if len(q) >= SYN_FLOOD_THRESHOLD:
        return True, f"Possible SYN FLOOD from {src_ip} (SYNs in {SYN_WINDOW_SEC}s: {len(q)})"
    return False, ""