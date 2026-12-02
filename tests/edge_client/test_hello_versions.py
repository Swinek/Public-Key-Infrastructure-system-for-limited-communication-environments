"""Wersje PKI w hello / hello-ack: numer CRL i skrót certyfikatów węzłów (neighbours.py), pominięcie
/pki/summary przy zgodnych wersjach (pki_sync.up_to_date) i brak zbędnego announce (contact.on_neighbour)."""

from __future__ import annotations

import importlib
import json

import pytest
from cryptography.hazmat.primitives import hashes

from tests.pki_factory import TestCA, der, pem

PEER_IP = "192.168.12.20"


@pytest.fixture(scope="module")
def ca():
    return TestCA()


@pytest.fixture
def node(edge_client_node_env, monkeypatch):
    monkeypatch.setenv("NODE_ID", "client_1")
    monkeypatch.delenv("CA_FINGERPRINT", raising=False)
    neighbours = importlib.import_module("neighbours")
    monkeypatch.setattr(neighbours, "wan_up", lambda: False)
    monkeypatch.setattr(neighbours, "p2p_interfaces", lambda: [
        {"ifname": "eth1", "ip": "192.168.12.10", "network": "192.168.12.0/24", "broadcast": "192.168.12.255"}])
    sync = importlib.import_module("pki_sync")
    monkeypatch.setattr(sync.contact, "announce", lambda *args, **kwargs: None)
    return neighbours, sync


def _certs():
    return importlib.import_module("certs")


def _with_crl(ca, number=5):
    store = _certs().get_store()
    store.set_ca(pem(ca.cert))
    store.update_crl(der(ca.crl(number=number)))
    return store


def _hello(versions=None, **extra):
    msg = {"t": "hello", "id": "client_2", "name": "client_2", "port": 8000, "wan": False}
    if versions is not None:
        msg.update(versions)
    msg.update(extra)
    return json.dumps(msg).encode()


def _transfers():
    return importlib.import_module("transfers").entries()


class FakeWire:
    """Peer odpowiada na /pki/summary; zapisuje, co pobrano."""

    def __init__(self, sync, monkeypatch, ca, number):
        self.requests = []
        summary = {"ca": {"fingerprint": ca.cert.fingerprint(hashes.SHA256()).hex(), "size": len(der(ca.cert))},
                   "crl": {"number": number, "size": 999}, "node_certs": {}}
        self.body = json.dumps(summary).encode()
        monkeypatch.setattr(sync.wire, "get", self.get)

    def get(self, url, limit):
        self.requests.append("/" + url.split("/", 3)[-1])
        return importlib.import_module("wire").Fetched(200, self.body, len(self.body) + 300)


# ---- hello -----------------------------------------------------------------------------------------------

def test_hello_carries_crl_number_and_node_cert_digest(node, ca):
    neighbours, _ = node
    _with_crl(ca, number=7)
    msg = json.loads(neighbours.packet("hello"))
    assert msg["crl"] == 7
    assert msg["nc"] == _certs().node_certs_digest({}) and len(msg["nc"]) == 16
    assert len(neighbours.packet("hello")) < 120  # nadal jeden mały datagram


def test_hello_without_root_ca_has_no_versions(node):
    neighbours, _ = node
    msg = json.loads(neighbours.packet("hello-ack"))
    assert msg["crl"] is None and msg["nc"] is None


def test_node_cert_digest_depends_only_on_the_set(node):
    digest = _certs().node_certs_digest
    assert digest({"a": "1", "b": "2"}) == digest({"b": "2", "a": "1"})
    assert digest({"a": "1"}) != digest({"a": "2"})


def test_received_versions_are_kept_only_for_this_contact(node):
    neighbours, _ = node
    entry = neighbours.handle_packet(_hello({"crl": 4, "nc": "0123456789abcdef"}), PEER_IP)
    assert entry["versions"] == {"crl": 4, "nc": "0123456789abcdef"}
    old = neighbours.handle_packet(_hello(), PEER_IP)  # węzeł bez tych pól (starsza wersja)
    assert old["versions"] is None


@pytest.mark.parametrize("bad", [{"crl": -1, "nc": "0123456789abcdef"}, {"crl": True, "nc": "0123456789abcdef"},
                                 {"crl": "4", "nc": "0123456789abcdef"}, {"crl": 4, "nc": "XYZ"},
                                 {"crl": 4, "nc": "0123456789ABCDEF"}])
def test_malformed_versions_are_dropped(node, bad):
    neighbours, _ = node
    versions = neighbours.handle_packet(_hello(bad), PEER_IP)["versions"]
    assert versions["crl"] is None or versions["nc"] is None


# ---- pki_sync: pominięcie summary ---------------------------------------------------------------------------

def _peer(neighbours, versions):
    contact = importlib.import_module("contact")
    return contact.neighbour_peer(neighbours.handle_packet(_hello(versions), PEER_IP))


@pytest.mark.parametrize("peer_crl", [5, 3])
def test_same_or_older_crl_and_same_certs_skip_summary(node, monkeypatch, ca, peer_crl):
    neighbours, sync = node
    _with_crl(ca, number=5)
    fake = FakeWire(sync, monkeypatch, ca, number=peer_crl)
    peer = _peer(neighbours, {"crl": peer_crl, "nc": _certs().node_certs_digest({})})
    assert sync.exchange(peer) == {"ca": "same", "crl": "same", "node_certs": "same"}
    assert fake.requests == []
    record = [r for r in _transfers() if r["kind"] == "summary"][-1]
    assert record["status"] == "skipped" and record["saved_bytes"] > 0 and record["wire_bytes"] == 0


def test_newer_crl_in_hello_fetches_summary(node, monkeypatch, ca):
    neighbours, sync = node
    _with_crl(ca, number=5)
    fake = FakeWire(sync, monkeypatch, ca, number=6)
    peer = _peer(neighbours, {"crl": 6, "nc": _certs().node_certs_digest({})})
    with pytest.raises(Exception):  # FakeWire nie ma /pki/crl - ważne, że summary pobrano
        sync.exchange(peer)
    assert fake.requests[0] == "/pki/summary"


def test_other_node_certificates_fetch_summary(node, monkeypatch, ca):
    neighbours, sync = node
    _with_crl(ca, number=5)
    fake = FakeWire(sync, monkeypatch, ca, number=5)
    sync.exchange(_peer(neighbours, {"crl": 5, "nc": _certs().node_certs_digest({"client_3": "42"})}))
    assert fake.requests == ["/pki/summary"]


def test_without_versions_or_for_the_portal_summary_is_fetched(node, monkeypatch, ca):
    neighbours, sync = node
    _with_crl(ca, number=5)
    fake = FakeWire(sync, monkeypatch, ca, number=5)
    contact = importlib.import_module("contact")
    sync.exchange(contact.neighbour_peer(neighbours.handle_packet(_hello(), PEER_IP)))  # stary węzeł
    portal = {**contact.portal_peer(), "versions": {"crl": 5, "nc": _certs().node_certs_digest({})}}
    sync.exchange(portal)
    assert fake.requests == ["/pki/summary", "/pki/summary"]


def test_node_without_root_ca_always_fetches_summary(node, monkeypatch, ca):
    neighbours, sync = node
    fake = FakeWire(sync, monkeypatch, ca, number=5)
    sync.exchange(_peer(neighbours, {"crl": 5, "nc": _certs().node_certs_digest({})}))
    assert fake.requests == ["/pki/summary"]


# ---- contact: zaległa CRL ----------------------------------------------------------------------------------

@pytest.fixture
def contact_calls(node, monkeypatch):
    contact = importlib.import_module("contact")
    calls = []
    monkeypatch.setattr(contact, "trigger", lambda peer: {"status": "running"})
    monkeypatch.setattr(contact, "_announce_to", lambda neighbour, reason: calls.append(reason))

    class ImmediateThread:
        def __init__(self, target, args, **kwargs):
            self.target, self.args = target, args

        def start(self):
            self.target(*self.args)

    monkeypatch.setattr(contact.threading, "Thread", ImmediateThread)
    return contact, calls


@pytest.mark.parametrize("sent_crl, announced", [(8, []), (9, []), (7, ["crl-8"])])
def test_hello_ack_suppresses_announce_only_when_our_hello_carried_the_pending_crl(
        node, contact_calls, monkeypatch, ca, sent_crl, announced):
    """Hello-ack = sąsiad dostał nasze hello. Announce jest zbędny tylko, gdy to hello niosło numer >= zaległego;
    CRL zapisana po wysłaniu hello (sent_crl=7, pending=8) nadal idzie announce'em."""
    neighbours, _ = node
    contact, calls = contact_calls
    monkeypatch.setattr(neighbours, "_send", lambda *args, **kwargs: None)
    _with_crl(ca, number=sent_crl)
    neighbours.discover()  # nasze hello na p2p_12 z numerem sent_crl
    peer_state = importlib.import_module("peer_state")
    peer_state.pending("client_2", 8)
    ack = _hello({"crl": 99, "nc": None}, t="hello-ack")  # nawet sfałszowane crl=99 niczego nie kasuje
    contact.on_neighbour(neighbours.handle_packet(ack, PEER_IP))
    assert calls == announced
    # Zaległość kasuje tylko /pki/ack po weryfikacji i zapisie - nie nieuwierzytelnione hello.
    assert peer_state.read()["client_2"]["pending"] == 8


def test_hello_ack_without_our_hello_still_gets_announce(node, contact_calls):
    """Hello-ack bez wysłanego przez nas hello (np. sfałszowany) - numer nieznany, announce zostaje."""
    neighbours, _ = node
    contact, calls = contact_calls
    importlib.import_module("peer_state").pending("client_2", 8)
    contact.on_neighbour(neighbours.handle_packet(_hello({"crl": 99, "nc": None}, t="hello-ack"), PEER_IP))
    assert calls == ["crl-8"]


def test_skipped_summary_does_not_write_peer_state(node, monkeypatch, ca):
    """Pominięcie summary na podstawie hello nie zapisuje nic do peer_state (dowolne id w pakiecie UDP)."""
    neighbours, sync = node
    _with_crl(ca, number=5)
    FakeWire(sync, monkeypatch, ca, number=5)
    for i in range(5):
        packet = json.dumps({"t": "hello", "id": f"fake_{i}", "port": 8000,
                             "crl": 0, "nc": _certs().node_certs_digest({})}).encode()
        contact = importlib.import_module("contact")
        sync.exchange(contact.neighbour_peer(neighbours.handle_packet(packet, PEER_IP)))
    assert importlib.import_module("peer_state").read() == {}


@pytest.mark.parametrize("port", ["1e999", "0", "70000", "-1"])
def test_bad_port_is_dropped(node, port):
    neighbours, _ = node
    data = ('{"t":"hello","id":"client_2","port":%s}' % port).encode()
    assert neighbours.handle_packet(data, PEER_IP) is None


def test_too_long_id_is_dropped(node):
    neighbours, _ = node
    assert neighbours.handle_packet(_hello(id="x" * 65), PEER_IP) is None


def test_listener_survives_a_packet_that_raises(node, monkeypatch):
    neighbours, _ = node
    monkeypatch.setattr(neighbours, "handle_packet", lambda data, ip: 1 / 0)
    received = [(b"zly", ("192.168.12.20", 8999)), (b"dobry", ("192.168.12.20", 8999))]
    handled = []

    class FakeSocket:
        def __init__(self, *args): pass
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def setsockopt(self, *args): pass
        def bind(self, *args): pass
        def recvfrom(self, size):
            if not received:
                raise SystemExit  # koniec testu
            data, addr = received.pop(0)
            handled.append(data)
            return data, addr

    monkeypatch.setattr(neighbours.socket, "socket", FakeSocket)
    with pytest.raises(SystemExit):
        neighbours._receive_loop()
    assert handled == [b"zly", b"dobry"]  # po wyjątku przy pierwszym pakiecie pętla odebrała drugi


def test_received_hello_with_versions_still_gets_pending_announce(node, contact_calls):
    """Po odebranym hello nasz hello-ack z numerem może zginąć - announce (TCP) zostaje jako zabezpieczenie."""
    neighbours, _ = node
    contact, calls = contact_calls
    importlib.import_module("peer_state").pending("client_2", 8)
    contact.on_neighbour(neighbours.handle_packet(_hello({"crl": 7, "nc": None}), PEER_IP))
    assert calls == ["crl-8"]


def test_extra_round_after_a_trigger_does_not_use_hello_versions(node, monkeypatch):
    """Wyzwalacz w trakcie kontaktu (np. announce CRL pobranej właśnie z WAN): kolejna runda bez wersji z hello."""
    import threading
    contact = importlib.import_module("contact")
    monkeypatch.setattr(contact, "_HANDLERS", [])  # tylko handler testu, bez sieci
    seen, release, started = [], threading.Event(), threading.Event()

    def handler(peer):
        seen.append(peer.get("versions"))
        if len(seen) == 1:
            started.set()
            release.wait(5)

    contact.register(handler)
    peer = {"kind": "neighbour", "id": "client_9", "url": "http://192.168.12.90:8000",
            "versions": {"crl": 5, "nc": "0123456789abcdef"}}
    worker = threading.Thread(target=contact.trigger, args=(peer, True))
    worker.start()
    assert started.wait(5)
    assert contact.trigger({k: v for k, v in peer.items() if k != "versions"})["status"] == "queued"
    release.set()
    worker.join(5)
    assert seen == [{"crl": 5, "nc": "0123456789abcdef"}, None]


def test_hello_without_versions_still_gets_pending_announce(node, contact_calls):
    neighbours, _ = node
    contact, calls = contact_calls
    importlib.import_module("peer_state").pending("client_2", 8)
    contact.on_neighbour(neighbours.handle_packet(_hello(), PEER_IP))
    assert calls == ["crl-8"]
