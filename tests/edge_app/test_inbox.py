"""Skrzynka Edge appa (edge_app/routers/messages.py): czytelne powody, gdy koperty nie da się (lub nie trzeba) otworzyć."""

from __future__ import annotations

import base64
import importlib

import pytest

from tests.pki_factory import TestCA, der, key_pem


@pytest.fixture(scope="module")
def ca():
    return TestCA()


@pytest.fixture
def messages(edge_app_env, monkeypatch, ca):
    monkeypatch.setenv("NODE_ID", "client_3")
    monkeypatch.setenv("APP_ID", "app_3")
    monkeypatch.setenv("CA_FINGERPRINT", ca.fingerprint)
    return importlib.import_module("routers.messages")


def _install(messages, ca, cert, key):
    store = importlib.import_module("pki").get_store()
    store.install_ca(der(ca.cert))
    store.install_node(der(cert), key_pem(key))


def _envelope(messages, recipient_cert, recipient="client_3", sender="client_1"):
    env = messages.Envelope(sender=sender, recipient=recipient, recipient_serial=str(recipient_cert.serial_number),
                            ephemeral_key="", nonce="", ciphertext="")
    point, nonce, ct = messages.ecies.encrypt(recipient_cert.public_key(), b'{"text":""}', messages._aad(env))
    b64 = lambda b: base64.b64encode(b).decode()
    env.ephemeral_key, env.nonce, env.ciphertext = b64(point), b64(nonce), b64(ct)
    return env


def test_carried_and_sent_envelopes_are_not_decrypted(messages, ca):
    cert, key = ca.issue("client_3")
    _install(messages, ca, cert, key)
    other, _ = ca.issue("client_2")
    env = _envelope(messages, other, recipient="client_2")
    carried = messages._entry(env, "carrier", [], None)
    assert carried["readable"] is False and "Przenoszona do client_2" in carried["reason"]
    assert "zmieniona" not in carried["reason"]  # nic nie sugeruje manipulacji
    sent = messages._entry(env, "sender", [], None)
    assert "Wysłana do client_2" in sent["reason"]


def test_message_for_the_previous_certificate_says_so(messages, ca):
    old, _ = ca.issue("client_3")
    new, new_key = ca.issue("client_3")  # klucz wymieniony po nowym wniosku CSR
    _install(messages, ca, new, new_key)
    entry = messages._entry(_envelope(messages, old), "recipient", [], None)
    assert entry["readable"] is False
    assert "poprzedniego certyfikatu" in entry["reason"] and str(old.serial_number) in entry["reason"]


class _Resp:
    def __init__(self, data):
        self.ok, self._data = True, data

    def json(self):
        return self._data


def test_inbox_takes_renewed_certificate_before_opening(messages, ca, monkeypatch):
    """Edge client ma już nowy certyfikat i klucz (odnowienie), Edge app jeszcze stary: wiadomość zaszyfrowana
    dla nowego certyfikatu otwiera się po pobraniu go z Edge clienta, a nie ląduje jako nieczytelna."""
    old, old_key = ca.issue("client_3")
    new, new_key = ca.issue("client_3")
    _install(messages, ca, old, old_key)
    text = messages.MARKER + _envelope(messages, new).model_dump_json()
    inbox = [{"msg_id": "a1", "message": text, "route": ["client_1", "client_3"]}]
    monkeypatch.setattr(messages, "_edge_client",
                        lambda method, path, **kw: _Resp({"messages": inbox} if "inbox" in path else {"items": []}))
    taken = []
    monkeypatch.setattr(messages, "ensure_certificate",
                        lambda: taken.append(True) or _install(messages, ca, new, new_key))

    entry = messages.get_inbox()["messages"][0]
    assert taken == [True]
    assert entry["readable"] is True  # otwarta nowym kluczem (nadawca bez podpisu w tym teście)
    assert messages.get_inbox()["messages"][0]["readable"] is True and taken == [True]  # klucz już aktualny


def test_clear_hides_listed_messages_only(messages, ca, monkeypatch):
    cert, key = ca.issue("client_3")
    _install(messages, ca, cert, key)
    other, _ = ca.issue("client_2")
    text = lambda env: messages.MARKER + env.model_dump_json()
    inbox = [{"msg_id": "a1", "message": text(_envelope(messages, cert)), "route": ["client_1", "client_3"]}]
    queue = [{"msg_id": "b2", "type": "msg", "message": text(_envelope(messages, other, recipient="client_2"))}]
    monkeypatch.setattr(messages, "_edge_client",
                        lambda method, path, **kw: _Resp({"messages": inbox} if "inbox" in path else {"items": queue}))

    assert [m["msg_id"] for m in messages.get_inbox()["messages"]] == ["a1", "b2"]
    assert messages.clear_inbox()["cleared"] == 2
    assert messages.get_inbox()["messages"] == []

    # nowa wiadomość po wyczyszczeniu jest widoczna; kopie u Edge clienta zostają nietknięte
    inbox.append({"msg_id": "c3", "message": text(_envelope(messages, cert)), "route": []})
    assert [m["msg_id"] for m in messages.get_inbox()["messages"]] == ["c3"]
    assert len(inbox) == 2 and len(queue) == 1
