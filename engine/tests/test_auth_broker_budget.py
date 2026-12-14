import http.client
import json

from open_kritt_engine import auth_broker


def test_broker_request_budget_rejects_second_scoped_request(tmp_path, monkeypatch):
    secret = tmp_path / "broker.json"
    auth_broker.write_auth_broker_config(secret, token="a" * 32, profiles={}, max_requests=1)
    monkeypatch.setattr(
        auth_broker,
        "_fetch_through_scope_proxy",
        lambda **_kwargs: {"status": 200, "body": "ok", "response_bytes": 2},
    )
    server = auth_broker.AuthBrokerServer(
        policy={"hosts": [{"value": "app.fixture.test", "state": "attackable"}], "mode": "standard"},
        secret_file=secret,
        proxy_port=1,
        log_path=None,
        bind_host="127.0.0.1",
        port=0,
    ).start()
    try:
        results = []
        for _ in range(2):
            connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=2)
            connection.request(
                "POST",
                "/request",
                body=json.dumps({"url": "https://app.fixture.test/", "method": "GET"}),
                headers={"Authorization": f"Bearer {'a' * 32}", "Content-Type": "application/json"},
            )
            response = connection.getresponse()
            results.append((response.status, json.loads(response.read())))
            connection.close()
        assert [status for status, _body in results] == [200, 429]
        assert "budget" in results[1][1]["error"]
    finally:
        server.stop()
