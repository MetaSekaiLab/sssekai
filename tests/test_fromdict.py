"""Regression tests for `fromdict`.

The Optional reduction used to match on `klass.__name__ == "Optional"`. On
Python 3.14 `Optional[T].__name__` is "Union", so `Optional[List[T]]` was never
reduced and `fromdict` raised IndexError (tuple index out of range) while
reading game API responses or a saved cache. These tests run on every
supported Python and pin the behaviour that must hold on all of them.
"""

from collections.abc import Mapping as ABCMapping
from dataclasses import dataclass
from io import BytesIO
from typing import (
    Dict,
    Generic,
    List,
    Mapping,
    Optional,
    Tuple,
    TypeVar,
    Union,
)

import pytest

from sssekai.abcache import (
    AbCache,
    AbCacheConfig,
    AbCacheEntry,
    AbCacheIndex,
    SekaiAppVersion,
    SekaiSystemData,
    SekaiUserAuthData,
    SSSekaiDatabase,
    fromdict,
)


APP_VERSION = dict(
    systemProfile="production",
    appVersion="5.0.0",
    multiPlayVersion="1",
    appVersionStatus="available",
    assetVersion="5.0.0.10",
)

ENTRY = dict(
    bundleName="music/song",
    cacheFileName="song.bin",
    cacheDirectoryName="music",
    hash="bundle-hash",
    category="sound",
    crc=1234,
    fileSize=8192,
    dependencies=["music/shared"],
    isBuiltin=False,
    paths=["assets/song"],
)


@dataclass
class Leaf:
    name: str


@dataclass
class Pep604Holder:
    leaves: List[Leaf] | None = None
    leaf: Leaf | None = None
    by_name: Mapping[str, Leaf] | None = None


@dataclass
class UnionHolder:
    value: Union[int, str, None] = None


def test_optional_list_of_dataclass():
    # The field that crashed `sssekai abcache` on Python 3.14.
    data = fromdict(SekaiSystemData, {"serverDate": 1, "appVersions": [APP_VERSION]})
    assert data.appVersions == [SekaiAppVersion(**APP_VERSION)]
    assert data.app_version_dict["5.0.0"].assetVersion == "5.0.0.10"


def test_optional_list_of_dict_is_kept_as_dicts():
    data = fromdict(
        SekaiUserAuthData,
        dict(
            sessionToken="t",
            appVersion="1",
            multiPlayVersion="1",
            dataVersion="1",
            assetVersion="1",
            configs=[{"key": "value"}],
            updatedResources={"a": [1, 2]},
            suiteMasterSplitPath=["x"],
        ),
    )
    assert data.configs == [{"key": "value"}]
    assert data.updatedResources == {"a": [1, 2]}
    assert data.suiteMasterSplitPath == ["x"]


def test_mapping_of_dataclass_with_optional_list_of_str():
    index = fromdict(AbCacheIndex, {"version": "1", "bundles": {"music/song": ENTRY}})
    entry = index.bundles["music/song"]
    assert isinstance(entry, AbCacheEntry)
    assert entry.paths == ["assets/song"]
    assert entry.md5Hash is None


def test_pep604_optional_fields():
    holder = fromdict(
        Pep604Holder,
        {
            "leaves": [{"name": "a"}],
            "leaf": {"name": "b"},
            "by_name": {"c": {"name": "c"}},
        },
    )
    assert holder.leaves == [Leaf("a")]
    assert holder.leaf == Leaf("b")
    assert holder.by_name == {"c": Leaf("c")}


@pytest.mark.parametrize("field", ["leaves", "leaf", "by_name"])
def test_optional_none_stays_none(field):
    holder = fromdict(Pep604Holder, {field: None})
    assert getattr(holder, field) is None


@pytest.mark.parametrize("value", [3, "three"])
def test_multi_type_union_is_passed_through(value):
    assert fromdict(UnionHolder, {"value": value}).value == value


@pytest.mark.parametrize(
    "klass, data",
    [
        (Optional[List[Leaf]], {"name": "not-a-list"}),
        (Optional[Mapping[str, Leaf]], ["not", "a", "dict"]),
        (List[str], {"k": "v"}),
    ],
)
def test_shape_mismatch_does_not_index_error(klass, data):
    # A value whose shape does not match its annotation must not raise
    # IndexError from reaching for a missing type argument.
    fromdict(klass, data, warn_missing_fields=False)


def test_cache_round_trip_with_app_versions():
    # Loading a saved cache goes through fromdict as well, so a cache holding
    # system data also failed to load on Python 3.14.
    cache = AbCache()
    cache.database = SSSekaiDatabase(
        config=AbCacheConfig("jp", "5.0.0", "android", "app-hash"),
        sekai_system_data=SekaiSystemData(
            serverDate=1, appVersions=[SekaiAppVersion(**APP_VERSION)]
        ),
        sekai_abcache_index=AbCacheIndex(
            "1", bundles={"music/song": AbCacheEntry(**ENTRY)}
        ),
    )
    stream = BytesIO()
    cache.save(stream)
    stream.seek(0)
    loaded = AbCache.from_file(stream)

    assert loaded.database.sekai_system_data.appVersions == [
        SekaiAppVersion(**APP_VERSION)
    ]
    assert loaded.get_entry_by_bundle_name("music/song") == AbCacheEntry(**ENTRY)


@pytest.mark.parametrize("mapping", [Dict, Mapping, ABCMapping])
def test_optional_mapping_of_nullable_leaf_lists(mapping):
    annotation = Optional[mapping[str, List[Optional[Optional[Leaf]]]]]
    raw = {"group": [None, {"name": "a"}]}
    assert fromdict(annotation, raw) == {"group": [None, Leaf("a")]}


def test_none_first_union():
    assert fromdict(Union[None, List[Leaf]], [{"name": "a"}]) == [Leaf("a")]


@pytest.mark.parametrize("annotation", [Tuple[int, ...], Tuple[int, int, int]])
@pytest.mark.parametrize("raw", [(1, 2, 3), [1, 2, 3]])
def test_tuple_annotation_preserves_input_shape(annotation, raw):
    assert fromdict(annotation, raw) == raw


def test_null_values_on_fields_with_nonoptional_annotations():
    db = fromdict(SSSekaiDatabase, {"config": None, "sekai_user_data": None})
    assert db.config is None
    assert db.sekai_user_data is None
    assert fromdict(AbCacheIndex, {"version": "1", "bundles": None}).bundles is None


@pytest.mark.parametrize(
    "annotation, raw",
    [(Union[Leaf, List[str], None], ["a"]), (Union[dict, Leaf], {"x": 1})],
)
def test_multi_type_union_passes_through_containers(annotation, raw):
    assert fromdict(annotation, raw) == raw


def test_three_way_union_passes_through_dict():
    raw = {"a": {"name": "a"}}
    assert fromdict(Union[str, Leaf, Mapping[str, Leaf]], raw) == raw


def test_generic_mapping_with_extra_type_argument():
    key = TypeVar("key")
    value = TypeVar("value")
    index = TypeVar("index")

    class IndexedDict(dict[key, value], Generic[key, value, index]):
        by_index: dict[index, key]

    raw = {"a": {"name": "a"}}
    assert fromdict(IndexedDict[str, Leaf, int], raw) == {"a": Leaf("a")}


def test_generated_typetree_optional_field(monkeypatch):
    from sssekai import generated

    monkeypatch.setattr(generated, "UTTCG_Classes", {})

    @generated.UTTCGen("OptionalField", {})
    class OptionalField:
        number: Optional[int]

    assert OptionalField(number=7).number == 7
