def test_liveness_does_not_depend_on_storage(client):
     response = client.get("/health/live")
     assert response.status_code == 200
     assert response.json()["status"] == "alive"
def test_readiness_fails_when_opensearch_is_unavailable(client, monkeypatch):
     monkeypatch.setattr("backend.app.main.check_postgres", lambda db: True)
     monkeypatch.setattr("backend.app.main.check_opensearch", lambda: "unreachable")
     response = client.get("/health/ready")
     assert response.status_code == 503
     assert response.json()["opensearch"] == "unreachable"
