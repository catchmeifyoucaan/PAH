import urllib.request

from open_kritt_engine.oast import OastServer


def test_oast_records_a_callback_and_correlates_its_token():
    with OastServer(host="127.0.0.1", port=0) as oast:
        token = oast.register()
        assert token and oast.url(token).endswith(f"/oast/{token}")
        with urllib.request.urlopen(oast.url(token), timeout=5) as response:
            assert response.status == 200
        hit = oast.wait(token, timeout=2)
        assert hit is not None
        assert hit.method == "GET"
        assert hit.path.endswith(token)
        assert oast.hits("unknown-token") == []
