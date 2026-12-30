import json
import struct
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from encrypp_common.notify import Notifier
from signer.app import create_app
from signer.keys import KeyError_, load_private_key, public_hex
from signer.policy import RELEASE_CONTEXT, SSH_MAGIC

ADMIN = "admin-secret-for-tests"
NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def sums_message(namespace=b"encrypp-release", alg=b"sha512", digest=bytes(64)) -> bytes:
    return SSH_MAGIC + ssh_string(namespace) + ssh_string(b"") + ssh_string(alg) + ssh_string(digest)


def release_message(version="0.7.0", issued=NOW, days=90, assets=6, fmt=1) -> bytes:
    names = [f"encrypp_{o}_{a}.{'zip' if o == 'windows' else 'tar.gz'}" for o in ("windows", "linux", "darwin") for a in ("amd64", "arm64")]
    doc = {"format": fmt, "version": version, "issued_at": issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
           "expires_at": (issued + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ"), "required": True, "summary": "x",
           "assets": [{"os": "x", "arch": "y", "name": n, "sha256": "0" * 64, "size": 1} for n in names[:assets]]}
    return RELEASE_CONTEXT + json.dumps(doc).encode()


class Alerts:
    def __init__(self):
        self.sent = []

    def notifier(self):
        def handler(req):
            self.sent.append(json.loads(req.read())["message"])
            return httpx.Response(200)
        return Notifier("http://n", httpx.Client(transport=httpx.MockTransport(handler)))


@pytest.fixture
def api():
    alerts = Alerts()
    clock = [NOW]
    client = TestClient(create_app(KEY, ADMIN, alerts.notifier(), now=lambda: clock[0]))
    return client, alerts, clock


def grant(client, version="0.7.0"):
    r = client.post("/v1/grants", json={"version": version}, headers={"authorization": f"Bearer {ADMIN}"})
    assert r.status_code == 200
    return r.json()["token"]


def sign(client, token, msg):
    return client.post("/v1/sign", content=msg, headers={"x-grant": token})


def test_signs_the_release_document_and_the_checksum_list_once_each_with_alerts_first(api):
    client, alerts, _ = api
    token = grant(client)
    r = sign(client, token, release_message())
    assert r.status_code == 200
    KEY.public_key().verify(bytes.fromhex(r.json()["signature"]), release_message())           # a real Ed25519 signature
    assert sign(client, token, sums_message()).status_code == 200
    assert sign(client, token, release_message()).status_code == 403                           # one release.json per grant
    assert sign(client, token, sums_message()).status_code == 403
    assert any("Signing release.json for release 0.7.0" in m for m in alerts.sent)
    assert any("Signing checksum list" not in m and "sums" in m for m in alerts.sent)


def test_public_key_matches(api):
    client, _, _ = api
    assert client.get("/v1/pubkey").json() == {"public": public_hex(KEY)}


@pytest.mark.parametrize("message, why", [
    (release_message(version="0.8.0"), "another version"),
    (release_message(days=400), "too long"),
    (release_message(issued=NOW - timedelta(hours=3)), "not issued now"),
    (release_message(assets=5), "six expected"),
    (release_message(fmt=2), "wrong format"),
    (sums_message(namespace=b"git"), "not a release checksum"),
    (sums_message(alg=b"sha256"), "not a release checksum"),
    (RELEASE_CONTEXT + b"not json", "not JSON"),
    (b"encrypp-inv data manifest v1\n{}", "not signed by this service"),
    (b"anything else", "not signed by this service"),
    (SSH_MAGIC + b"\x00\x00", "malformed"),
])
def test_refuses_everything_outside_the_grant(api, message, why):
    client, alerts, _ = api
    r = sign(client, grant(client), message)
    assert r.status_code == 403 and why in r.json()["reason"]
    assert any("refused" in m for m in alerts.sent)


def test_no_grant_wrong_grant_expired_or_revoked_grant_cannot_sign(api):
    client, _, clock = api
    assert sign(client, "nope", release_message()).status_code == 401
    assert client.post("/v1/sign", content=release_message()).status_code == 401
    token = grant(client)
    clock[0] = NOW + timedelta(hours=3)
    assert sign(client, token, release_message(issued=clock[0])).status_code == 401           # expired grants are gone or refused
    clock[0] = NOW
    token = grant(client)
    client.post("/v1/grants/revoke", json={"token": token}, headers={"authorization": f"Bearer {ADMIN}"})
    assert sign(client, token, release_message()).status_code == 401


def test_only_the_admin_opens_or_revokes_grants_and_few_stay_open(api):
    client, _, _ = api
    assert client.post("/v1/grants", json={"version": "0.7.0"}).status_code == 401
    assert client.post("/v1/grants", json={"version": "0.7.0"}, headers={"authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/v1/grants/revoke", json={"token": "x" * 30}).status_code == 401
    assert client.post("/v1/grants", json={"version": "bad"}, headers={"authorization": f"Bearer {ADMIN}"}).status_code == 422
    for _ in range(4):
        grant(client)
    assert client.post("/v1/grants", json={"version": "0.7.0"}, headers={"authorization": f"Bearer {ADMIN}"}).status_code == 429


def test_oversized_message_is_refused(api):
    client, _, _ = api
    assert sign(client, grant(client), b"x" * (64 * 1024 + 1)).status_code == 413


def test_key_loading():
    from cryptography.hazmat.primitives import serialization
    pem = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    assert public_hex(load_private_key(pem)) == public_hex(KEY)
    assert public_hex(load_private_key(bytes(range(32)).hex())) == public_hex(KEY)
    with pytest.raises(KeyError_):
        load_private_key("not a key")
