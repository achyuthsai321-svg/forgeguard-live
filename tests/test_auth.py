import pytest
from starlette.websockets import WebSocketDisconnect

from tests.conftest import login


def test_dashboard_requires_authentication(client):
     response = client.get("/", follow_redirects=False)
     assert response.status_code == 401
def test_valid_login_sets_http_only_cookie(client, users):
     response = login(client, "viewer@example.com")
     cookie = response.headers["set-cookie"].lower()
     assert "httponly" in cookie
     assert "samesite=strict" in cookie
def test_viewer_cannot_create_enrollment_token(client, users):
     login(client, "viewer@example.com")
     response = client.post("/api/v1/enrollment-tokens", json={"label": "host"})
     assert response.status_code == 403
def test_admin_can_create_enrollment_token(client, users):
     login(client, "admin@example.com")
     response = client.post("/api/v1/enrollment-tokens", json={"label": "host"})
     assert response.status_code == 200
     assert len(response.json()["token"]) >= 20
def test_websocket_rejects_anonymous_client(client):
     with pytest.raises(WebSocketDisconnect) as error:
          with client.websocket_connect("/ws/events"):
               pytest.fail("anonymous connection accepted")
     assert error.value.code == 4401
def test_authenticated_websocket_connects(client, users):
     login(client, "viewer@example.com")
     with client.websocket_connect("/ws/events") as websocket:
          websocket.send_text("ready")
