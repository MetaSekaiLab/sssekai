import pickle
from io import BytesIO
from unittest.mock import Mock

import pytest
from msgpack import packb

from sssekai import __version_tuple__
from sssekai.abcache import (
    CACHE_FORMAT_VERSION,
    CACHE_MAGIC,
    AbCache,
    AbCacheConfig,
    AbCacheEntry,
    AbCacheIndex,
    SekaiUserData,
    SekaiUserRegistrationData,
    SSSekaiDatabase,
    UnsupportedCacheFormatError,
)


HEADER = CACHE_MAGIC + bytes([CACHE_FORMAT_VERSION])


@pytest.mark.parametrize("protocol", [0, pickle.HIGHEST_PROTOCOL])
def test_legacy_cache_refused_before_object_restoration(protocol, monkeypatch):
    # The pickle contains only an ordinary legacy database. Observe the callback
    # in the test process so the fixture itself has no filesystem side effects.
    data = pickle.dumps(SSSekaiDatabase(), protocol=protocol)
    restore = Mock()
    monkeypatch.setattr(SSSekaiDatabase, "__setstate__", restore, raising=False)
    with pytest.raises(UnsupportedCacheFormatError):
        AbCache.from_file(BytesIO(data))
    restore.assert_not_called()


def test_cache_round_trip():
    config = AbCacheConfig("tw", "1.0", "android", "app-hash", "test-credential")
    entry = AbCacheEntry(
        bundleName="music/song",
        cacheFileName="song.bin",
        cacheDirectoryName="music",
        hash="bundle-hash",
        category="sound",
        crc=1234,
        fileSize=8192,
        dependencies=["music/shared"],
        isBuiltin=False,
        md5Hash="md5",
        downloadPath="audio",
    )
    cache = AbCache()
    cache.database = SSSekaiDatabase(
        config=config,
        sekai_abcache_index=AbCacheIndex("1", bundles={entry.bundleName: entry}),
        sekai_user_data=SekaiUserData(
            SekaiUserRegistrationData(42), updatedResources={7: "resource"}
        ),
    )
    cache.headers["X-Test"] = "offline"
    stream = BytesIO()
    cache.save(stream)
    stream.seek(0)
    loaded = AbCache.from_file(stream)

    assert loaded.config.app_region == "tw"
    assert loaded.config.auth_credential == "test-credential"
    assert loaded.config.version == __version_tuple__
    assert isinstance(loaded.config.version, tuple)
    assert loaded.config.is_up_to_date
    assert loaded.get_entry_by_bundle_name(entry.bundleName) == entry
    assert loaded.database.sekai_user_auth_data is None
    assert loaded.database.sekai_user_data.updatedResources == {7: "resource"}
    assert loaded.headers["x-test"] == "offline"


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"garbage", id="garbage"),
        pytest.param(CACHE_MAGIC[:-1], id="partial-magic"),
        pytest.param(b"?" + HEADER[1:] + packb({}), id="wrong-magic"),
        pytest.param(CACHE_MAGIC, id="missing-version"),
        pytest.param(HEADER + packb({"config": None})[:-1], id="truncated-body"),
        pytest.param(HEADER + packb({"config": None}), id="null-config"),
        pytest.param(HEADER + packb([1, 2, 3]), id="non-dict-body"),
    ],
)
def test_malformed_cache_refused(data, monkeypatch):
    def forbid_pickle(*args, **kwargs):
        pytest.fail("malformed cache reached pickle")

    monkeypatch.setattr(pickle, "load", forbid_pickle)
    monkeypatch.setattr(pickle, "loads", forbid_pickle)
    with pytest.raises(UnsupportedCacheFormatError):
        AbCache.from_file(BytesIO(data))


def test_unknown_format_version_refused():
    stream = BytesIO()
    AbCache().save(stream)
    stream.seek(len(CACHE_MAGIC))
    stream.write(bytes([CACHE_FORMAT_VERSION + 1]))
    stream.seek(0)
    with pytest.raises(UnsupportedCacheFormatError):
        AbCache.from_file(stream)
