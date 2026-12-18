import base64

import jwt
import pytest
from fastapi.testclient import TestClient

from agentmesh.auth_server import ClientRecord, create_auth_app
from agentmesh.tokens import KeyPair

ISS = "http://auth.test"
AUD = "http://api.test"


@pytest.fixture()
def client():
    key = KeyPair.generate()
    clients = {"svc": ClientRecord.create("s3cret", ["read", "write"], [AUD])}
    app = create_auth_app(key, ISS, clients)
    return TestClient(app), key


def form(**over):
    base = {"grant_type": "client_credentials", "client_id": "svc", "client_secret": "s3cret",
            "scope": "read", "resource": AUD}
    base.update(over)
    return base


def test_token_issued_with_audience_and_scope(client):
    c, key = client
    r = c.post("/oauth/token", data=form())
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "Bearer" and r.headers["cache-control"] == "no-store"
    claims = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert claims["aud"] == AUD and claims["scope"] == "read" and claims["sub"] == "svc"


def test_basic_auth_is_accepted(client):
    c, _ = client
    basic = base64.b64encode(b"svc:s3cret").decode()
    data = form()
    data.pop("client_id"), data.pop("client_secret")
    assert c.post("/oauth/token", data=data, headers={"Authorization": f"Basic {basic}"}).status_code == 200


@pytest.mark.parametrize("over,status,error", [
    ({"client_secret": "wrong"}, 401, "invalid_client"),
    ({"client_id": "nobody"}, 401, "invalid_client"),
    ({"grant_type": "password"}, 400, "unsupported_grant_type"),
    ({"scope": "admin"}, 400, "invalid_scope"),
    ({"scope": "read admin"}, 400, "invalid_scope"),
    ({"scope": ""}, 400, "invalid_scope"),
    ({"resource": "http://evil.test"}, 400, "invalid_target"),
    ({"resource": ""}, 400, "invalid_target"),
])
def test_rejections(client, over, status, error):
    c, _ = client
    r = c.post("/oauth/token", data=form(**over))
    assert r.status_code == status and r.json()["error"] == error


def test_secret_is_stored_only_as_digest():
    record = ClientRecord.create("s3cret", ["read"], [AUD])
    assert "s3cret" not in repr(record) and len(record.secret_digest) == 64


def test_jwks_and_metadata(client):
    c, key = client
    assert c.get("/.well-known/jwks.json").json()["keys"][0]["kid"] == key.kid
    meta = c.get("/.well-known/oauth-authorization-server").json()
    assert meta["token_endpoint"] == f"{ISS}/oauth/token" and meta["grant_types_supported"] == ["client_credentials"]
