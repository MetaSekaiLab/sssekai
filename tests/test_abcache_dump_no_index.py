import base64
import json
import logging
import sys

from sssekai.__main__ import __main__
from sssekai.abcache import AbCache, AbCacheConfig


def _jwt(user_id):
    payload = json.dumps({"userId": user_id}).encode()
    return "e30.%s.sig" % base64.b64encode(payload).decode().rstrip("=")


def test_abcache_dump_without_index_reports_failure_cleanly(
    tmp_path, monkeypatch, caplog
):
    # Issue #13: when the cache update fails on a fresh cache,
    # `abcache --dump` must report the failure and exit cleanly instead of
    # crashing in asdict(None).
    db = tmp_path / "abcache.db"
    dump = tmp_path / "index.json"
    cache = AbCache(AbCacheConfig("jp", "7.1.1", "android", "hash", _jwt("cached")))
    with open(db, "wb") as f:
        cache.save(f)

    monkeypatch.setattr(AbCache, "update_signatures", lambda self: None)
    monkeypatch.setattr(AbCache, "update_client_headers", lambda self: None)

    def fail_update(self):
        raise RuntimeError("asset-info 403")

    monkeypatch.setattr(AbCache, "update_abcache_index", fail_update)
    argv = [
        "sssekai",
        "abcache",
        "--db",
        str(db),
        "--app-region",
        "jp",
        "--app-version",
        "7.1.1",
        "--app-appHash",
        "hash",
        "--dump",
        str(dump),
    ]
    monkeypatch.setattr(sys, "argv", argv)

    with caplog.at_level(logging.ERROR):
        rc = __main__()

    assert rc == 1
    assert not dump.exists()
    messages = " | ".join(r.getMessage() for r in caplog.records)
    assert "asdict" not in messages
    assert "AssetBundle index" in messages
