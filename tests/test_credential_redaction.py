"""Credentials and session headers must not reach logs, repr() or the abserve
page (which renders `{fs.cache}`), while their real values keep working."""

import base64
import copy
import dataclasses
import json
import logging
from email.parser import BytesHeaderParser
from http.client import HTTPConnection
from io import BytesIO

import fsspec
import pytest
from msgpack import packb, unpackb
from requests import Request, Response

from sssekai.__main__ import create_parser
from sssekai.abcache import (
    CACHE_MAGIC,
    AbCache,
    AbCacheConfig,
    AbCacheEntry,
    AbCacheIndex,
    RedactedHeaders,
    RedactedSessionHeaders,
    RedactedStr,
    SekaiUserAuthData,
    SekaiUserData,
    SekaiUserRegistrationData,
)
from sssekai.abcache.auth import register_as_anonymous_user_sega
from sssekai.abcache.fs import AbCacheFilesystem
from sssekai.crypto.APIManager import decrypt, encrypt
from sssekai.entrypoint import abserve

SECRET = "SUPER_SECRET_JWT_TOKEN_1234567890"


def _fake_jwt(user_id=1, signature="sig"):
    payload = base64.b64encode(json.dumps({"userId": user_id}).encode()).decode()
    return "e30." + payload.rstrip("=") + "." + signature


def _user_data():
    return SekaiUserData(
        userRegistration=SekaiUserRegistrationData(userId=1),
        credential=SECRET,
        sessionToken=SECRET,
    )


def _auth_data():
    return SekaiUserAuthData(
        sessionToken=SECRET,
        appVersion="1.0.0",
        multiPlayVersion="1.0.0",
        dataVersion="1.0.0",
        assetVersion="1.0.0",
    )


def _secret_cache():
    """Every place a secret can live holds SECRET."""
    cache = AbCache(AbCacheConfig("jp", "1.0.0", "android", "hash", SECRET))
    cache.database.sekai_user_data = _user_data()
    cache.database.sekai_user_auth_data = _auth_data()
    # save() persists the live session headers into cached_headers.
    cache.headers["X-Session-Token"] = cache.database.sekai_user_auth_data.sessionToken
    cache.headers["Cookie"] = SECRET
    return cache


def _round_trip(cache):
    stream = BytesIO()
    cache.save(stream)
    stream.seek(0)
    return AbCache.from_file(stream)


def _views(cache):
    return [
        str(cache),  # abserve footer: f"<i>{fs.cache}</i>"
        repr(cache),
        repr(cache.config),
        repr(cache.database),
        repr(dataclasses.asdict(cache.database)),
        repr(cache.headers),
        repr(vars(cache)),
    ]


def test_config_and_cache_repr_hide_credential():
    cache = AbCache(AbCacheConfig("jp", "1.0.0", "android", "hash", SECRET))
    assert SECRET not in repr(cache.config)
    assert SECRET not in f"<i>{cache}</i>"
    assert cache.config.auth_credential == SECRET


def test_credential_assigned_after_construction_is_wrapped():
    # The CLI and auth.py set the credential on an existing config.
    config = AbCacheConfig("jp", "1.0.0", "android", "hash")
    assert config.auth_credential is None
    config.auth_credential = SECRET
    assert isinstance(config.auth_credential, RedactedStr)
    assert SECRET not in repr(config)


def test_user_and_auth_data_repr_hide_tokens():
    assert SECRET not in repr(_user_data())
    assert SECRET not in repr(_auth_data())
    assert SECRET not in repr(dataclasses.asdict(_user_data()))
    assert SECRET not in repr(dataclasses.asdict(_auth_data()))


def test_no_view_of_a_live_cache_leaks():
    cache = _secret_cache()
    assert isinstance(cache.headers, RedactedSessionHeaders)
    for view in _views(cache):
        assert SECRET not in view


def test_save_and_load_do_not_log_secrets(caplog):
    caplog.set_level(logging.DEBUG)
    cache = _secret_cache()
    _round_trip(cache)
    assert "Saving cache" in caplog.text and "Cache loaded" in caplog.text
    assert SECRET not in caplog.text


def test_loaded_cache_is_redacted_and_values_still_work():
    loaded = _round_trip(_secret_cache())
    db = loaded.database
    assert isinstance(loaded.config.auth_credential, RedactedStr)
    assert isinstance(db.sekai_user_data.credential, RedactedStr)
    assert isinstance(db.sekai_user_data.sessionToken, RedactedStr)
    assert isinstance(db.sekai_user_auth_data.sessionToken, RedactedStr)
    assert isinstance(db.cached_headers, RedactedHeaders)
    assert isinstance(loaded.headers, RedactedSessionHeaders)
    for view in _views(loaded):
        assert SECRET not in view
    # Hidden, not lost: the real values are still there to authenticate with.
    assert loaded.config.auth_credential == SECRET
    assert db.sekai_user_data.credential == SECRET
    assert db.sekai_user_auth_data.sessionToken == SECRET
    assert loaded.headers["x-session-token"] == SECRET
    assert loaded.headers["Cookie"] == SECRET


def test_session_headers_copy_stays_redacted():
    cache = _secret_cache()
    copied = cache.headers.copy()
    assert isinstance(copied, RedactedSessionHeaders)
    assert SECRET not in repr(copied)
    assert copied["X-Session-Token"] == SECRET


def test_non_string_values_are_not_wrapped():
    config = AbCacheConfig("jp", "1.0.0", "android", "hash", None)
    assert config.auth_credential is None
    user = SekaiUserData(userRegistration=SekaiUserRegistrationData(userId=1))
    assert user.credential is None and user.sessionToken is None


def test_registered_user_data_is_dataclass_and_not_leaked(caplog, monkeypatch):
    cache = AbCache(AbCacheConfig("jp", "1.0.0", "android", "hash"))
    cache.headers["X-Platform"] = "Android"
    cache.headers["X-DeviceModel"] = "test"
    cache.headers["X-OperatingSystem"] = "Android"
    credential = _fake_jwt(signature=SECRET)

    monkeypatch.setattr(cache, "_update_request_headers", lambda: None)
    monkeypatch.setattr(cache, "update_signatures", lambda: None)
    monkeypatch.setattr(cache, "request_packed", lambda *a, **kw: object())
    monkeypatch.setattr(
        cache,
        "response_to_dict",
        lambda resp: {"credential": credential, "userRegistration": {"userId": 1}},
    )

    caplog.set_level(logging.DEBUG)
    returned = register_as_anonymous_user_sega(cache)
    assert isinstance(cache.database.sekai_user_data, SekaiUserData)
    assert returned is cache.database.sekai_user_data
    assert cache.SEKAI_CREDENTIAL == credential
    assert SECRET not in repr(cache.database)
    assert SECRET not in repr(dataclasses.asdict(cache.database))
    assert SECRET not in caplog.text
    # Exercise the registered-data fallback without the config masking it.
    cache.config.auth_credential = None
    assert _round_trip(cache).SEKAI_CREDENTIAL == credential


@pytest.mark.parametrize("region", ["jp", "en", "tw", "kr", "cn"])
def test_cli_credential_reaches_auth_request_and_stays_out_of_logs(
    region, tmp_path, caplog, monkeypatch
):
    jwt = _fake_jwt(user_id=42, signature=SECRET)
    is_row = region in {"tw", "kr", "cn"}
    credential = base64.b64encode(jwt.encode()).decode() if is_row else jwt
    session_token = "test-session-after-login"
    cookie = "CloudFront-Signature=test-cookie"
    auth_requests = []
    suite_headers = []

    def send(cache, request, **kwargs):
        url = request.url
        response = Response()
        response.url = url
        response.status_code = 200
        body = {}
        if url.endswith("/api/signature"):
            response.headers["Set-Cookie"] = cookie
        elif url.endswith("/api/system"):
            body = {"serverDate": 1, "appVersions": [{
                "systemProfile": "production", "appVersion": "6.4.0",
                "multiPlayVersion": "1", "appVersionStatus": "available",
                "assetVersion": "1",
            }]}
        elif url.endswith("/auth"):
            payload = unpackb(decrypt(request.body, cache._keyset(url)))
            auth_requests.append((request.method, payload))
            body = {
                "userRegistration": {"userId": 42}, "sessionToken": session_token,
                "appVersion": "6.4.0", "multiPlayVersion": "1",
                "dataVersion": "1", "assetVersion": "1",
            }
        elif url.endswith("/api/suite/user/42"):
            suite_headers.append(request.headers)
            if is_row:
                assert cache.database.sekai_user_data.user_credentials == session_token
        else:
            assert url == cache.SEKAI_API_GAMEVERSION_ENDPOINT + "/6.4.0/app-hash"
            body = {"profile": "production", "assetbundleHostHash": "host",
                    "domain": "game.invalid"}
        response._content = encrypt(packb(body), cache._keyset(url))
        return response

    monkeypatch.setattr(AbCache, "send", send)
    caplog.set_level(logging.DEBUG)
    args = create_parser().parse_args([
        "abcache", "--db", str(tmp_path / "cache.db"), "--app-region", region,
        "--app-version", "6.4.0", "--app-appHash", "app-hash",
        "--auth-credential", credential, "--dump-user-data", str(tmp_path / "user"),
    ])
    args.func(args)
    if is_row:
        assert auth_requests == [("POST", {
            "accessToken": credential, "deviceId": None, "userID": 0,
        })]
    else:
        assert auth_requests == [("PUT", {"credential": jwt, "deviceId": None})]
    headers, = suite_headers
    assert headers["x-session-token"] == session_token
    if region == "jp":
        assert headers["cookie"] == cookie
    assert "Set config:" in caplog.text
    for value in (SECRET, credential, session_token, cookie):
        assert value not in caplog.text


@pytest.mark.parametrize("clone", [copy.copy, copy.deepcopy, dataclasses.replace])
def test_copied_database_preserves_values_and_redaction(clone):
    db = _round_trip(_secret_cache()).database
    copied = clone(db)
    fields = dataclasses.asdict(copied)
    assert SECRET not in repr(copied)
    assert SECRET not in repr(fields)
    # Lookup with a plain str checks both hashing and equality.
    assert {fields["config"]["auth_credential"]: 1}[SECRET] == 1
    assert fields["cached_headers"]["Cookie"] == SECRET
    assert fields["sekai_user_data"]["sessionToken"] == SECRET


def test_existing_msgpack_credentials_keep_their_distinct_values_on_resave():
    # A format-v1 file produced before the wrappers existed.
    user = {"userRegistration": {"userId": 42}, "credential": "registration-jwt",
            "sessionToken": "row-session"}
    auth = {"sessionToken": "auth-session", "appVersion": "1", "multiPlayVersion": "1",
            "dataVersion": "1", "assetVersion": "1"}
    config = {"app_region": "en", "app_version": "1", "app_platform": "android",
              "app_hash": "hash", "auth_credential": "account-jwt"}
    headers = {"x-session-token": "header-session", "Cookie": "CloudFront-Signature=abc"}
    body = {"config": config, "cached_headers": headers, "sekai_user_data": user,
            "sekai_user_auth_data": auth}
    prefix = CACHE_MAGIC + b"\x01"
    loaded = AbCache.from_file(BytesIO(prefix + packb(body, use_bin_type=True)))
    views = "\n".join(_views(loaded))
    for secret in (config["auth_credential"], user["credential"], user["sessionToken"],
                   auth["sessionToken"], *headers.values()):
        assert secret not in views
    stream = BytesIO()
    loaded.save(stream)
    assert stream.getvalue().startswith(prefix)
    saved = unpackb(stream.getvalue()[len(prefix):], raw=False)
    assert saved["config"]["auth_credential"] == config["auth_credential"]
    assert saved["sekai_user_data"]["credential"] == user["credential"]
    assert saved["sekai_user_data"]["sessionToken"] == user["sessionToken"]
    assert saved["sekai_user_auth_data"]["sessionToken"] == auth["sessionToken"]
    for name, value in headers.items():
        assert saved["cached_headers"][name] == value


def test_abserve_listing_from_filesystem_hides_credentials(monkeypatch):
    cache = _secret_cache()
    entry = AbCacheEntry("song", "song", "", "hash", "audio", 0, 100, [], False)
    cache.database.sekai_abcache_index = AbCacheIndex("1", bundles={"song": entry})
    fs = AbCacheFilesystem(cache_obj=_round_trip(cache), skip_instance_cache=True)
    monkeypatch.setattr(abserve, "fs", fs)
    handler = object.__new__(abserve.AbServeHTTPRequestHandler)
    page = handler.format_listing("/").decode()
    assert "song" in page and "AbCache(" in page
    assert SECRET not in page


def test_filesystem_uses_the_requested_account(monkeypatch):
    monkeypatch.setattr(AbCacheFilesystem, "_cache", {})
    first, second = [
        AbCache(AbCacheConfig("jp", "1", "android", "hash", _fake_jwt(user_id)))
        for user_id in (101, 102)
    ]
    assert AbCacheFilesystem(cache_obj=first).cache is first
    assert AbCacheFilesystem(cache_obj=second).cache is second


@pytest.mark.parametrize("reload", [False, True], ids=["live", "msgpack"])
def test_prepared_request_merges_headers_case_insensitively(reload):
    cache = _secret_cache()
    if reload:
        cache = _round_trip(cache)
    request = Request("GET", "https://game.invalid/", headers={"coOkie": "override"})
    prepared = cache.prepare_request(request)
    assert prepared.headers["cookie"] == "override"
    assert prepared.headers["x-session-token"] == SECRET
    assert cache.headers["Cookie"] == SECRET
    assert SECRET not in repr(prepared)

    # Capture the HTTP serializer's bytes in memory, before any socket I/O.
    wire = BytesIO()
    connection = HTTPConnection("game.invalid")
    connection.send = wire.write
    connection.request(prepared.method, prepared.path_url, headers=prepared.headers)
    _, header_block = wire.getvalue().split(b"\r\n", 1)
    sent = BytesHeaderParser().parsebytes(header_block)
    assert sent["X-Session-Token"] == SECRET
    assert sent["Cookie"] == "override"


def test_cached_header_copy_stays_redacted():
    headers = _round_trip(_secret_cache()).database.cached_headers.copy()
    assert headers["Cookie"] == SECRET
    assert SECRET not in repr(headers)


@pytest.fixture
def account_caches():
    accounts = []
    for user_id, bundle in [(101, "alpha"), (102, "beta")]:
        cache = AbCache(AbCacheConfig("jp", "1", "android", "hash", _fake_jwt(user_id)))
        entry = AbCacheEntry(bundle, bundle, "", "hash", "audio", 0, 1, [], False)
        cache.database.sekai_abcache_index = AbCacheIndex("1", bundles={bundle: entry})
        accounts.append(cache)
    return accounts


def test_filesystem_lists_each_accounts_own_index(account_caches):
    first, second = [AbCacheFilesystem(cache_obj=cache) for cache in account_caches]
    assert first.ls("/", detail=False) == ["/alpha"]
    assert second.ls("/", detail=False) == ["/beta"]


def test_chained_filesystem_uses_requested_account(account_caches, tmp_path):
    for account in account_caches:
        outer, _ = fsspec.core.url_to_fs(
            "simplecache::abcache://song",
            simplecache={"cache_storage": str(tmp_path)},
            abcache={"cache_obj": account},
        )
        assert outer.fs.cache is account


def test_filesystem_uses_current_configured_account(account_caches, monkeypatch):
    monkeypatch.setattr(AbCacheFilesystem, "_cache", {})
    for account in account_caches:
        monkeypatch.setitem(fsspec.config.conf, "abcache", {"cache_obj": account})
        assert fsspec.filesystem("abcache").cache is account


def test_falsy_cache_fallback_reuses_path_filesystem(tmp_path, monkeypatch):
    path = tmp_path / "cache.db"
    with path.open("wb") as stream:
        _secret_cache().save(stream)
    monkeypatch.setattr(AbCache, "update_client_headers", lambda self: None)
    first = AbCacheFilesystem(fo=str(path), cache_obj=False)
    assert AbCacheFilesystem(fo=str(path), cache_obj=False) is first
