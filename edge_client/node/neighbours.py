"""Neighbour discovery over the radio links: a one-time hello when a link is established.

The node does not know the topology in advance and there is no periodic traffic on the radio links.
When a link comes up (`client.sh link up`, or node start for the initial links) the node sends ONE
hello broadcast on each of its P2P interfaces; every node that hears it registers the sender and
answers with ONE unicast hello-ack. Two packets per link establishment, nothing afterwards.

A neighbour stays a neighbour as long as the link exists: an entry is valid only while its address
lies in a subnet of one of this node's current P2P interfaces. `client.sh link down` removes the
interface, so the neighbour disappears immediately - checked locally, without any radio traffic.

Every hello / hello-ack received is a contact with that neighbour (contact.on_neighbour) - the
moment when Stage 3 exchanges (CRL/CA sync, store-and-forward) run over this link.

Hello packets are not authenticated - they only say who is on the link. Data exchanged with a
neighbour is verified separately (CA signature); authenticating the neighbour itself is Stage 4.

WAN flag: every hello / hello-ack says whether its sender has a WAN link to the centre right now ("wan").
The sender checks it locally (a default route exists only while the node is on internet_net - all other
networks are internal), so it costs no extra packet. `client.sh internet on/off` makes the node send a new
hello on all its links, so the neighbours learn the change. saf.py uses the flag to give a carried
certificate request first only to a neighbour with a WAN link. The flag is an unauthenticated hint: it decides
only who gets a copy first, never whether a request is accepted.

PKI versions: every hello / hello-ack also carries the sender's CRL number ("crl") and a 16-hex digest of the node
certificates it holds ("nc", certs.node_certs_digest). The receiver skips GET /pki/summary in the contact started by
this packet when it already has that CRL (or a newer one) and the same node certificates (pki_sync.py) - an
unchanged link costs the two hello packets and the store-and-forward offer. Also only hints: a wrong value makes
the node fetch a summary it did not need, or not fetch from this neighbour now; it never makes it store anything.
"""
import ipaddress
import json
import socket
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional

import config
import contact
from utils import has_default_gateway

_LOCK = threading.Lock()
_TABLE: Dict[str, Dict[str, Any]] = {}
_started = False

_P2P_NET = ipaddress.ip_network(config.P2P_CIDR)
_SENT_CRL: Dict[str, Optional[int]] = {}  # P2P network -> CRL number put in the last hello sent on it
MAX_ID_LENGTH = 64  # node id = CN of a node certificate (certs.NODE_CN)


def _network_of(ip: str) -> Optional[str]:
    """The P2P network of this node that contains `ip` (the link a packet came over)."""
    addr = ipaddress.ip_address(ip)
    return next((i["network"] for i in p2p_interfaces() if addr in ipaddress.ip_network(i["network"])), None)

HELLO = "hello"
HELLO_ACK = "hello-ack"


def parse_ip_addr(output: str) -> List[Dict[str, str]]:
    """Parses `ip -4 -o addr show` into P2P interfaces: [{"ifname", "ip", "network", "broadcast"}]."""
    result = []
    for line in output.splitlines():
        parts = line.split()
        if "inet" not in parts:
            continue
        try:
            iface = ipaddress.ip_interface(parts[parts.index("inet") + 1])
        except (ValueError, IndexError):
            continue
        if iface.ip not in _P2P_NET:
            continue
        result.append({
            "ifname": parts[1],
            "ip": str(iface.ip),
            "network": str(iface.network),
            "broadcast": str(iface.network.broadcast_address),
        })
    return result


def p2p_interfaces() -> List[Dict[str, str]]:
    """Current P2P interfaces of this node (changes with `client.sh link up/down`)."""
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_ip_addr(out)


def wan_up() -> bool:
    """True while this node has a WAN link to the centre (internet_net is the only network with a gateway)."""
    return has_default_gateway()


def versions() -> Dict[str, Any]:
    """CRL number and node-certificate digest of this node for the hello (certs.CertStore.hello_state)."""
    import certs  # lazy: the store reads files, the hello listener must start even if they are broken
    try:
        return certs.get_store().hello_state()
    except Exception as exc:  # a hello without versions only means the neighbour asks for /pki/summary
        print(f"[HELLO] PKI versions unavailable: {exc}")
        return {"crl": None, "nc": None}


def packet(kind: str) -> bytes:
    return json.dumps(
        {"t": kind, "id": config.NODE_ID, "name": config.NODE_NAME, "port": config.PORT, "wan": wan_up(),
         **versions()},
        separators=(",", ":"),
    ).encode()


def _hint_crl(value: Any) -> Optional[int]:
    return value if type(value) is int and value >= 0 else None


def _hint_nc(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and len(value) == 16 and all(c in "0123456789abcdef" for c in value) else None


def handle_packet(data: bytes, src_ip: str, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Registers the sender of a hello / hello-ack. Returns the neighbour entry (with "reply": True
    for a hello, which must be answered with a hello-ack, and "lost_wan": True when the neighbour had
    a WAN link and does not have it any more), or None when the packet is ignored."""
    now = time.time() if now is None else now
    try:
        if ipaddress.ip_address(src_ip) not in _P2P_NET:
            return None
        msg = json.loads(data.decode())
        kind = msg["t"]
        node_id = str(msg["id"])
        port = int(msg.get("port", config.PORT))
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, OverflowError):  # e.g. "port": 1e999
        return None
    if kind not in (HELLO, HELLO_ACK) or node_id == config.NODE_ID or not 0 < len(node_id) <= MAX_ID_LENGTH \
            or not 0 < port < 65536:
        return None
    with _LOCK:
        entry = _TABLE.get(node_id)
        if entry is None or entry["ip"] != src_ip:
            entry = {"id": node_id, "connected_since": now}
            _TABLE[node_id] = entry
        had_wan = entry.get("wan") is True
        wan = msg.get("wan") is True  # older nodes send no flag: no WAN assumed
        entry.update({"name": str(msg.get("name") or node_id), "ip": src_ip, "port": port, "wan": wan,
                      "crl": _hint_crl(msg.get("crl")), "nc": _hint_nc(msg.get("nc"))})
        # "versions": the sender's state at this very moment - valid only for the contact this packet starts
        # (a later contact, e.g. after an announce, must not rely on what is stored in the table).
        versions = {"crl": entry["crl"], "nc": entry["nc"]} if "crl" in msg else None
        # For a hello-ack: the CRL number this node put in the hello it answers (None if unknown).
        sent_crl = _SENT_CRL.get(_network_of(src_ip)) if kind == HELLO_ACK else None
        return {**entry, "reply": kind == HELLO, "lost_wan": had_wan and not wan, "versions": versions,
                "sent_crl": sent_crl}


def current(interfaces: Optional[List[Dict[str, str]]] = None) -> List[Dict[str, Any]]:
    """Neighbours on links that exist right now, sorted by id. Entries whose link is gone are removed."""
    interfaces = p2p_interfaces() if interfaces is None else interfaces
    networks = [ipaddress.ip_network(i["network"]) for i in interfaces]
    with _LOCK:
        for node_id in [k for k, v in _TABLE.items()
                        if not any(ipaddress.ip_address(v["ip"]) in net for net in networks)]:
            del _TABLE[node_id]
        return sorted((dict(v) for v in _TABLE.values()), key=lambda n: n["id"])


def get(node_id: str) -> Optional[Dict[str, Any]]:
    for n in current():
        if n["id"] == node_id:
            return n
    return None


def is_radio(ip: Optional[str]) -> bool:
    """True for an address on a radio link (P2P_CIDR) - not the local host, mgmt_N or internet_net."""
    try:
        return ip is not None and ipaddress.ip_address(ip) in _P2P_NET
    except ValueError:
        return False


def by_ip(ip: Optional[str]) -> Optional[Dict[str, Any]]:
    """Neighbour that has this address (the source of an incoming request), without checking the links."""
    with _LOCK:
        return next((dict(v) for v in _TABLE.values() if v["ip"] == ip), None)


def _send(payload: bytes, local_ip: str, target: str, broadcast: bool = False) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        if broadcast:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind((local_ip, 0))
        s.sendto(payload, (target, config.HELLO_PORT))


def discover(network: Optional[str] = None) -> List[str]:
    """Sends one hello on every P2P interface, or only on the one in `network` (the link that just came up -
    the other links are unchanged and need no new exchange). Returns used IPs."""
    used = []
    for iface in p2p_interfaces():
        if network and iface["network"] != str(ipaddress.ip_network(network, strict=False)):
            continue
        try:
            payload = packet(HELLO)
            with _LOCK:  # before sending: the hello-ack may come back at once
                _SENT_CRL[iface["network"]] = _hint_crl(json.loads(payload).get("crl"))
            _send(payload, iface["ip"], iface["broadcast"], broadcast=True)
            used.append(iface["ip"])
        except OSError as e:
            print(f"[HELLO] Send on {iface['ifname']} ({iface['ip']}) failed: {e}")
    return used


def release_withheld(exclude: Optional[str] = None) -> List[str]:
    """No neighbour with a WAN link any more: tell the other neighbours to pull the certificate requests
    that were kept for that neighbour (saf.offer). Nothing is sent when no request waits here, or when every one
    was already taken by a neighbour with WAN (it went on to the portal - spreading it would only waste the links)."""
    import saf  # saf imports this module
    if any(n.get("wan") for n in current()) or not saf.carries_requests():
        return []
    print("[HELLO] No neighbour with a WAN link - carried certificate requests offered to all neighbours")
    return contact.announce("saf-csr", exclude=exclude)


def refresh() -> Dict[str, Any]:
    """Drops neighbours whose link is gone (called by `client.sh link down`, no radio traffic). When one of them
    had a WAN link, the requests kept for it are released to the remaining neighbours."""
    with _LOCK:
        wan_before = {k for k, v in _TABLE.items() if v.get("wan")}
    remaining = current()
    lost = sorted(wan_before - {n["id"] for n in remaining})
    announced = release_withheld() if lost else []
    return {"neighbours": [n["id"] for n in remaining], "lost_wan_neighbours": lost, "announced_to": announced}


def _receive_loop() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", config.HELLO_PORT))
        while True:
            data, (src_ip, _) = s.recvfrom(1024)
            try:
                _handle_received(data, src_ip)
            except Exception as exc:  # one bad packet must never stop the listener (and with it all contacts)
                print(f"[HELLO] Packet from {src_ip} dropped: {type(exc).__name__} ({exc})")


def _handle_received(data: bytes, src_ip: str) -> None:
    entry = handle_packet(data, src_ip)
    if not entry:
        return
    # Contact with this neighbour: the receiver of a hello and the receiver of the hello-ack
    # each start their own exchange with the other (contact.py).
    contact.on_neighbour(entry)
    if entry["lost_wan"]:
        release_withheld(exclude=entry["id"])
    if not entry["reply"]:
        return
    src = ipaddress.ip_address(src_ip)
    local = next((i["ip"] for i in p2p_interfaces() if src in ipaddress.ip_network(i["network"])), None)
    if local:
        try:
            _send(packet(HELLO_ACK), local, src_ip)
        except OSError as e:
            print(f"[HELLO] Ack to {src_ip} failed: {e}")


def start() -> None:
    """Starts the listener and greets neighbours on the links that exist at node start (once per process)."""
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_receive_loop, name="hello-rx", daemon=True).start()
    time.sleep(0.2)  # listener ready before our own hello can be answered
    discover()
