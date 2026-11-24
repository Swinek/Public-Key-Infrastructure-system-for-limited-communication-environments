"""Końcowe użycie certyfikatu: uwierzytelnianie Edge app wyzwaniem i podpisem (edge_app/routers/auth.py)."""

from __future__ import annotations

import base64
import importlib

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.pki_factory import DAY, NOW, TestCA, key_pem, pem


@pytest.fixture(scope="module")
def ca():
    return TestCA()


@pytest.fixture
def auth(edge_app_env, monkeypatch, ca):
    """Moduł auth aplikacji app_1 z zainstalowanym CA, certyfikatem client_1 i bieżącą CRL."""
    monkeypatch.setenv("NODE_ID", "client_1")
    monkeypatch.setenv("APP_ID", "app_1")
    monkeypatch.setenv("CA_FINGERPRINT", ca.fingerprint)
    pki = importlib.import_module("pki")
    cert, key = ca.issue("client_1", not_before=NOW - DAY, not_after=NOW + 3650 * DAY)
    store = pki.get_store()
    store.install(pem(ca.cert), pem(cert), key_pem(key))
    store.update_crl(pem(ca.crl(this_update=NOW - DAY, next_update=NOW + 3650 * DAY)))
    return importlib.import_module("routers.auth")


def _peer_proof(auth, ca, nonce, verifier="app_1", cn="client_2", **issue):
    """Dowód, jaki przedstawiłby inny węzeł: jego certyfikat i podpis wyzwania jego kluczem."""
    cert, key = ca.issue(cn, **issue)
    signature = base64.b64encode(auth.sign(key, auth.signed_message(nonce, verifier))).decode()
    return pem(cert).decode(), signature


def test_valid_proof_is_accepted(auth, ca):
    nonce = auth.issue_challenge()
    cert_pem, sig = _peer_proof(auth, ca, nonce, not_after=NOW + 3650 * DAY)
    result = auth.verify_proof(nonce, cert_pem, sig)
    assert result["authenticated"] is True
    assert result["peer"] == "client_2"
    assert result["verdict"]["status"] == "valid"


def test_nonce_is_single_use(auth, ca):
    nonce = auth.issue_challenge()
    cert_pem, sig = _peer_proof(auth, ca, nonce, not_after=NOW + 3650 * DAY)
    assert auth.verify_proof(nonce, cert_pem, sig)["authenticated"] is True
    replay = auth.verify_proof(nonce, cert_pem, sig)
    assert replay["authenticated"] is False and "nonce" in replay["reason"]


def test_unknown_nonce_is_rejected(auth, ca):
    cert_pem, sig = _peer_proof(auth, ca, "made-up", not_after=NOW + 3650 * DAY)
    assert auth.verify_proof("made-up", cert_pem, sig)["authenticated"] is False


def test_proof_for_another_verifier_is_rejected(auth, ca):
    """Podpis związany z innym weryfikatorem (app_3) nie może być przekazany dalej do app_1."""
    nonce = auth.issue_challenge()
    cert_pem, sig = _peer_proof(auth, ca, nonce, verifier="app_3", not_after=NOW + 3650 * DAY)
    result = auth.verify_proof(nonce, cert_pem, sig)
    assert result["authenticated"] is False and "Podpis" in result["reason"]


def test_signature_with_other_key_is_rejected(auth, ca):
    nonce = auth.issue_challenge()
    cert_pem, _ = _peer_proof(auth, ca, nonce, not_after=NOW + 3650 * DAY)
    _, stolen_sig = _peer_proof(auth, ca, nonce, not_after=NOW + 3650 * DAY)
    assert auth.verify_proof(nonce, cert_pem, stolen_sig)["authenticated"] is False


def test_certificate_from_foreign_ca_is_rejected(auth):
    foreign = TestCA("Foreign CA")
    nonce = auth.issue_challenge()
    cert_pem, sig = _peer_proof(auth, foreign, nonce, not_after=NOW + 3650 * DAY)
    result = auth.verify_proof(nonce, cert_pem, sig)
    assert result["authenticated"] is False
    assert result["verdict"]["status"] == "invalid"


def test_revoked_certificate_is_rejected(auth, ca):
    cert, key = ca.issue("client_2", not_after=NOW + 3650 * DAY)
    pki = importlib.import_module("pki")
    pki.get_store().update_crl(pem(ca.crl(revoked=[cert], number=2, this_update=NOW, next_update=NOW + 3650 * DAY)))
    nonce = auth.issue_challenge()
    sig = base64.b64encode(auth.sign(key, auth.signed_message(nonce, "app_1"))).decode()
    result = auth.verify_proof(nonce, pem(cert).decode(), sig)
    assert result["authenticated"] is False
    assert result["verdict"]["status"] == "revoked"


def test_own_proof_round_trip(auth):
    """make_proof podpisuje własnym kluczem; ten sam węzeł potrafi go zweryfikować (ten sam CA)."""
    nonce = auth.issue_challenge()
    proof = auth.make_proof(nonce, "app_1")
    result = auth.verify_proof(nonce, proof["certificate"], proof["signature"])
    assert result["authenticated"] is True and result["peer"] == "client_1"


def test_node_of_edge_app(auth):
    """app_N to Edge app węzła client_N – tego CN wymaga się od certyfikatu partnera."""
    assert auth.node_of("app_2") == "client_2"
    assert auth.node_of("app_13") == "client_13"


def test_proof_with_certificate_of_another_node_is_rejected(auth, ca):
    """Ważny certyfikat client_3 nie uwierzytelnia partnera, od którego oczekiwano client_2."""
    nonce = auth.issue_challenge()
    cert_pem, sig = _peer_proof(auth, ca, nonce, cn="client_3", not_after=NOW + 3650 * DAY)
    result = auth.verify_proof(nonce, cert_pem, sig, expected_node="client_2")
    assert result["authenticated"] is False
    assert result["peer"] == "client_3" and "client_2" in result["reason"]
    assert result["verdict"]["status"] == "valid"  # certyfikat sam w sobie jest ważny

    nonce = auth.issue_challenge()
    cert_pem, sig = _peer_proof(auth, ca, nonce, cn="client_2", not_after=NOW + 3650 * DAY)
    assert auth.verify_proof(nonce, cert_pem, sig, expected_node="client_2")["authenticated"] is True


class _Response:
    def __init__(self, body):
        self.body, self.ok, self.status_code = body, True, 200

    def json(self):
        return self.body


@pytest.mark.parametrize("peer_cn, authenticated", [("client_2", True), ("client_3", False)])
def test_peer_must_present_certificate_of_chosen_node(auth, ca, monkeypatch, peer_cn, authenticated):
    """app_1 uwierzytelnia app_2: pod adresem app_2 odpowiada węzeł z ważnym certyfikatem peer_cn."""
    cert, key = ca.issue(peer_cn, not_after=NOW + 3650 * DAY)
    monkeypatch.setattr(auth, "ensure_certificate", lambda: None)

    def fake_get(url, timeout):
        return _Response({"app_id": "app_2", "nonce": "peer-nonce", "expires_in": 60})

    def fake_post(url, json, timeout):
        if url.endswith("/api/auth/verify"):  # partner przyjmuje nasz dowód i wydaje sesję na rundę 2
            return _Response({"authenticated": True, "reason": "ok", "peer": "client_1", "verdict": None,
                              "session": "s-1"})
        assert json["session"] == "s-1"  # runda 2 tylko z sesją z rundy 1
        signature = auth.sign(key, auth.signed_message(json["nonce"], json["verifier"]))
        return _Response({"app_id": "app_2", "certificate": pem(cert).decode(),
                          "signature": base64.b64encode(signature).decode()})

    monkeypatch.setattr(auth.requests, "get", fake_get)
    monkeypatch.setattr(auth.requests, "post", fake_post)
    result = auth.authenticate_peer(auth.PeerRequest(peer="app_2"))
    assert result["authenticated"] is authenticated
    assert "session" not in result["peer_verified_us"]  # zużyty token nie trafia do operatora
    assert result["we_verified_peer"]["peer"] == peer_cn
    if not authenticated:
        assert "client_2" in result["we_verified_peer"]["reason"]


def test_api_challenge_and_peer_validation(auth, monkeypatch):
    refreshed = []
    monkeypatch.setattr(auth, "ensure_certificate", lambda: refreshed.append(True))
    app = FastAPI()
    app.include_router(auth.router)
    client = TestClient(app)
    body = client.get("/api/auth/challenge").json()
    assert body["app_id"] == "app_1" and len(body["nonce"]) >= 32
    assert refreshed == [True]  # przed wyzwaniem aplikacja odświeża dane od Edge clienta
    assert client.post("/api/auth/peer", json={"peer": "app_1"}).status_code == 400
    assert client.post("/api/auth/peer", json={"peer": "client_2"}).status_code == 400


def test_prove_without_certificate_is_conflict(edge_app_env, monkeypatch):
    monkeypatch.setenv("APP_ID", "app_1")
    auth = importlib.import_module("routers.auth")
    app = FastAPI()
    app.include_router(auth.router)
    session = auth.open_session("client_2")
    resp = TestClient(app).post("/api/auth/prove", json={"nonce": "x", "verifier": "app_2", "session": session})
    assert resp.status_code == 409


def _api(auth):
    app = FastAPI()
    app.include_router(auth.router)
    return TestClient(app)


def test_verified_peer_gets_single_use_session_for_round_two(auth, ca):
    client = _api(auth)
    nonce = auth.issue_challenge()
    cert, signature = _peer_proof(auth, ca, nonce, cn="client_2", not_after=NOW + 3650 * DAY)
    verdict = client.post("/api/auth/verify", json={"nonce": nonce, "certificate": cert, "signature": signature}).json()
    assert verdict["authenticated"] is True and verdict["session"]
    # Runda 2: client_2 prosi app_1 o podpis swojego wyzwania - dostaje go tylko raz.
    prove = {"nonce": "n2", "verifier": "app_2", "session": verdict["session"]}
    proof = client.post("/api/auth/prove", json=prove)
    assert proof.status_code == 200
    message = auth.signed_message("n2", "app_2")
    assert auth.signature_valid(auth.pki.store.load_certificate(proof.json()["certificate"].encode()),
                                base64.b64decode(proof.json()["signature"]), message)
    assert client.post("/api/auth/prove", json=prove).status_code == 403


def test_failed_verify_gives_no_session(auth, ca):
    nonce = auth.issue_challenge()
    cert, signature = _peer_proof(auth, ca, nonce, verifier="app_9", not_after=NOW + 3650 * DAY)
    verdict = _api(auth).post("/api/auth/verify", json={"nonce": nonce, "certificate": cert,
                                                         "signature": signature}).json()
    assert verdict["authenticated"] is False and "session" not in verdict


@pytest.mark.parametrize("session_cn, verifier", [
    (None, "app_2"),         # brak sesji: podpis na żądanie dowolnej aplikacji w app_net
    ("client_3", "app_2"),   # sesja węzła 3 nie pozwala zamówić podpisu „dla app_2”
    ("client_2", "client_2"),  # weryfikujący musi być aplikacją app_N
])
def test_prove_is_not_a_signing_oracle(auth, session_cn, verifier):
    """Atak: M bierze wyzwanie od B i prosi A o podpis „dla app_B”, by przedstawić go B jako A."""
    session = auth.open_session(session_cn) if session_cn else ""
    resp = _api(auth).post("/api/auth/prove", json={"nonce": "nonce-of-B", "verifier": verifier, "session": session})
    assert resp.status_code == 403


def test_token_expires_after_challenge_ttl(auth, monkeypatch):
    session = auth.open_session("client_2")
    later = auth.time.monotonic() + auth.config.CHALLENGE_TTL_SECONDS + 1
    monkeypatch.setattr(auth.time, "monotonic", lambda: later)
    resp = _api(auth).post("/api/auth/prove", json={"nonce": "n", "verifier": "app_2", "session": session})
    assert resp.status_code == 403


def test_attacker_with_own_valid_certificate_cannot_order_proof_for_another_node(auth, ca):
    """M (client_3, ważny certyfikat) uwierzytelnia się u A, a potem prosi A o podpis wyzwania B „dla app_2”."""
    client = _api(auth)

    def token_for_m():
        nonce = auth.issue_challenge()
        cert, signature = _peer_proof(auth, ca, nonce, cn="client_3", not_after=NOW + 3650 * DAY)
        verdict = client.post("/api/auth/verify", json={"nonce": nonce, "certificate": cert,
                                                         "signature": signature}).json()
        assert verdict["authenticated"] is True
        return verdict["session"]

    attack = client.post("/api/auth/prove", json={"nonce": "nonce-of-B", "verifier": "app_2", "session": token_for_m()})
    assert attack.status_code == 403
    # Ten sam M może dostać podpis tylko dla siebie (zwykła runda 2 z jego własnym wyzwaniem).
    own = client.post("/api/auth/prove", json={"nonce": "nonce-of-M", "verifier": "app_3", "session": token_for_m()})
    assert own.status_code == 200


def test_verifier_with_newline_cannot_forge_log_line(auth, capsys):
    resp = _api(auth).post("/api/auth/prove", json={"nonce": "n", "verifier": "app_2\n[AUTH] forged OK",
                                                    "session": auth.open_session("client_2")})
    assert resp.status_code == 403
    lines = [line for line in capsys.readouterr().out.splitlines() if "[AUTH]" in line]
    assert len(lines) == 1 and "forged" in lines[0]  # cała nazwa w jednej linii (repr)


def test_round_two_is_skipped_when_peer_did_not_authenticate_us(auth, monkeypatch):
    monkeypatch.setattr(auth, "ensure_certificate", lambda: None)
    calls = []

    def fake_get(url, timeout):
        return _Response({"app_id": "app_2", "nonce": "peer-nonce", "expires_in": 60})

    def fake_post(url, json, timeout):
        calls.append(url)
        return _Response({"authenticated": False, "reason": "revoked", "peer": "client_1", "verdict": None})

    monkeypatch.setattr(auth.requests, "get", fake_get)
    monkeypatch.setattr(auth.requests, "post", fake_post)
    result = auth.authenticate_peer(auth.PeerRequest(peer="app_2"))
    assert result["authenticated"] is False
    assert [u.rsplit("/", 1)[-1] for u in calls] == ["verify"]  # bez /prove
    assert "Runda 2 pominięta" in result["we_verified_peer"]["reason"]
