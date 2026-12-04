import base64
import json
import sys
from unittest.mock import Mock

import pytest

import sssekai.abcache.auth
from sssekai.__main__ import __main__
from sssekai.abcache import AbCache, AbCacheConfig


def _jwt(user_id):
    payload = json.dumps({"userId": user_id}).encode()
    return "e30.%s.sig" % base64.b64encode(payload).decode().rstrip("=")


@pytest.mark.parametrize(
    "cached_region, cli_credential, expected",
    [
        ("jp", None, _jwt("cached")),  # reused from the cache
        ("jp", _jwt("cli"), _jwt("cli")),  # --auth-credential wins
        ("en", None, None),  # dropped when the region changes
    ],
)
def test_abcache_cli_credential(
    tmp_path, monkeypatch, cached_region, cli_credential, expected
):
    db = tmp_path / "abcache.db"
    cache = AbCache(
        AbCacheConfig(cached_region, "7.1.1", "android", "hash", _jwt("cached"))
    )
    with open(db, "wb") as f:
        cache.save(f)

    seen = []
    monkeypatch.setattr(
        AbCache, "update_signatures", lambda self: seen.append(self.config.auth_credential)
    )
    monkeypatch.setattr(AbCache, "update_client_headers", lambda self: None)
    monkeypatch.setattr(AbCache, "update_abcache_index", lambda self: None)
    monkeypatch.setattr(sssekai.abcache.auth, "register_as_anonymous_user_sega", Mock())
    argv = ["sssekai", "abcache", "--db", str(db), "--app-region", "jp"]
    argv += ["--app-version", "7.1.1", "--app-appHash", "hash"]
    if cli_credential:
        argv += ["--auth-credential", cli_credential]
    monkeypatch.setattr(sys, "argv", argv)

    __main__()
    assert seen[0] == expected


@pytest.mark.parametrize(
    "region, token, endpoint, expected",
    [
        ("jp", None, "SEKAI_API_SYSTEM_DATA", "none"),
        ("jp", "solved", "SEKAI_API_SYSTEM_DATA", "solved"),
        ("jp", "solved", "SEKAI_ISSUE_SIGNATURE_ENDPOINT", None),
        ("en", "solved", "SEKAI_API_SYSTEM_DATA", None),
    ],
)
def test_waf_token_only_on_jp_game_api(region, token, endpoint, expected):
    cache = AbCache(AbCacheConfig(region, "7.1.1", "android", "hash"))
    cache.waf_token = token
    cache.request = Mock(return_value=Mock(status_code=200))
    cache.request_packed("GET", getattr(cache, endpoint))
    headers = cache.request.call_args.kwargs.get("headers") or {}
    assert headers.get("x-aws-waf-token") == expected
