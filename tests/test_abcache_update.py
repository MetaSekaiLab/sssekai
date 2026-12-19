import logging
import sys
from unittest.mock import Mock

import pytest

import sssekai.abcache.auth
from sssekai.__main__ import __main__
from sssekai.abcache import (
    AbCache,
    AbCacheConfig,
    SekaiGameVersionData,
    SekaiUserData,
    fromdict,
)

INFO_URL = (
    "https://n-production-host-assetbundle-info.sekai-en.com"
    "/api/version/6.1.50.50/assethash/os/android"
)


def _run(monkeypatch, tmp_path, *args):
    argv = ["sssekai", "abcache", "--db", str(tmp_path / "abcache.db")]
    argv += ["--app-region", "en", "--app-version", "6.1.6", "--app-appHash", "hash"]
    argv += ["--app-asset-version", "6.1.50.50", "--app-asset-hash", "assethash"]
    monkeypatch.setattr(sys, "argv", argv + list(args))
    return __main__()


def test_en_asset_info_url_has_asset_hash():
    config = AbCacheConfig("en", "6.1.6", "android", "hash")
    config.asset_host = "host"
    config.asset_version = "6.1.50.50"
    config.asset_hash = "assethash"
    assert AbCache(config).SEKAI_AB_INFO_ENDPOINT == INFO_URL


def test_en_asset_host_is_fetched_without_login(monkeypatch, tmp_path):
    def gameversion(self):
        self.database.sekai_gameversion_data = SekaiGameVersionData(
            "production", "host", "domain"
        )

    urls = []
    register = Mock()
    monkeypatch.setattr(
        sssekai.abcache.auth, "register_as_anonymous_user_sega", register
    )
    monkeypatch.setattr(AbCache, "_update_gameversion_data", gameversion)
    monkeypatch.setattr(
        AbCache,
        "update_abcache_index",
        lambda self: urls.append(self.SEKAI_AB_INFO_ENDPOINT),
    )
    _run(monkeypatch, tmp_path)
    assert urls == [INFO_URL]
    register.assert_not_called()


@pytest.mark.parametrize("option", ["--dump", "--download-dir"])
def test_failed_update_without_index_exits_cleanly(
    monkeypatch, tmp_path, caplog, option
):
    monkeypatch.setattr(
        AbCache, "update_abcache_index", Mock(side_effect=RuntimeError("403"))
    )
    out = tmp_path / "out"
    assert _run(monkeypatch, tmp_path, "--app-asset-host", "host", option, str(out)) == 1
    assert not out.exists()
    assert caplog.messages[-1].startswith("No AssetBundle index")


def test_en_user_data_fields_are_known(caplog):
    data = {"userRegistration": {"userId": 1}, "helpShiftGlDigest": "digest"}
    with caplog.at_level(logging.ERROR):
        assert fromdict(SekaiUserData, data).helpShiftGlDigest == "digest"
    assert not caplog.records
