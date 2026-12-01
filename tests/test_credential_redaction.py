"""Credentials must stay out of logs, repr() and the abserve page, and still work."""

import base64
import dataclasses
import json
import logging
from io import BytesIO

from sssekai.abcache import (
    AbCache,
    AbCacheConfig,
    SekaiUserAuthData,
    SekaiUserData,
    SekaiUserRegistrationData,
)
from sssekai.abcache.auth import register_as_anonymous_user_sega
from sssekai.abcache.fs import AbCacheFilesystem

SECRET = "SUPER_SECRET_TOKEN_1234567890"


def _cache():
    cache = AbCache(AbCacheConfig("jp", "1", "android", "hash"))
    cache.config.auth_credential = SECRET  # assigned later, as the CLI does
    cache.database.sekai_user_data = SekaiUserData(
        SekaiUserRegistrationData(1), credential=SECRET, sessionToken=SECRET
    )
    cache.database.sekai_user_auth_data = SekaiUserAuthData(SECRET, "1", "1", "1", "1")
    cache.headers["X-Session-Token"] = SECRET
    cache.headers["Cookie"] = SECRET
    return cache


def _views(cache):
    # str(cache) is what abserve renders in its page footer.
    db = cache.database
    return [str(cache), repr(db), repr(dataclasses.asdict(db)), repr(vars(cache))]


def test_live_cache_hides_secrets():
    for view in _views(_cache()):
        assert SECRET not in view


def test_saved_cache_hides_secrets_and_keeps_values(caplog):
    caplog.set_level(logging.DEBUG)
    stream = BytesIO()
    _cache().save(stream)
    stream.seek(0)
    loaded = AbCache.from_file(stream)
    for view in _views(loaded) + [caplog.text]:
        assert SECRET not in view
    assert loaded.config.auth_credential == SECRET
    assert loaded.database.sekai_user_auth_data.sessionToken == SECRET
    assert loaded.headers["x-session-token"] == SECRET


def test_registered_user_data_is_a_hidden_dataclass(monkeypatch):
    payload = base64.b64encode(json.dumps({"userId": 1}).encode()).decode()
    credential = "e30." + payload + "." + SECRET
    cache = AbCache(AbCacheConfig("jp", "1", "android", "hash"))
    cache.headers.update(
        {"X-Platform": "a", "X-DeviceModel": "b", "X-OperatingSystem": "c"}
    )
    monkeypatch.setattr(cache, "_update_request_headers", lambda: None)
    monkeypatch.setattr(cache, "update_signatures", lambda: None)
    monkeypatch.setattr(cache, "request_packed", lambda *a, **kw: None)
    monkeypatch.setattr(
        cache,
        "response_to_dict",
        lambda resp: {"credential": credential, "userRegistration": {"userId": 1}},
    )
    register_as_anonymous_user_sega(cache)
    assert isinstance(cache.database.sekai_user_data, SekaiUserData)
    assert SECRET not in repr(cache.database)


def test_two_accounts_get_their_own_filesystem():
    first, second = (
        AbCache(AbCacheConfig("jp", "1", "android", "hash", SECRET + user))
        for user in ("a", "b")
    )
    assert AbCacheFilesystem(cache_obj=first).cache is first
    assert AbCacheFilesystem(cache_obj=second).cache is second
