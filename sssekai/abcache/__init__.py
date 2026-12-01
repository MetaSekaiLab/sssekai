from collections import defaultdict
from typing import BinaryIO, List, Mapping, Optional, Union, Tuple, get_args, get_origin
from logging import getLogger
from dataclasses import dataclass, fields, is_dataclass, field, asdict
from functools import cached_property
from base64 import b64encode, b64decode
import json
import types

logger = getLogger("sssekai.abcache")

REGION_JP_EN = {"jp", "en"}
REGION_ROW = {"tw", "kr", "cn"}
REGION_OPTIONS = REGION_JP_EN | REGION_ROW


class RedactedStr(str):
    """A credential that behaves like a str but shows `<redacted>` in repr.

    `field(repr=False)` alone is not enough: `dataclasses.asdict` copies the
    value out of the dataclass, and a plain str there prints in full.
    """

    def __repr__(self):
        return "<redacted>"


class _RedactsSecrets:
    """Wrap the fields named in `_secret_fields` as RedactedStr on every
    assignment: dataclass __init__ (including fromdict() on cache load) and
    later assignments such as the CLI setting `config.auth_credential`."""

    _secret_fields = ()

    def __setattr__(self, name, value):
        if (
            name in self._secret_fields
            and isinstance(value, str)
            and not isinstance(value, RedactedStr)
        ):
            value = RedactedStr(value)
        super().__setattr__(name, value)


# `Optional[T]` and `T | None` have one of these as their origin. On Python
# 3.14+ typing.Union and types.UnionType are the same type.
_UNION_ORIGINS = (Union, types.UnionType)


def _unwrap_optional(klass):
    """Reduce `Optional[T]` / `T | None` to `T`.

    Matching on `klass.__name__ == "Optional"` stops working on Python 3.14,
    where `Optional[T].__name__` is "Union"; before 3.14 `T | None` has no
    `__name__` at all. A union of more than one real type is left unchanged.
    """
    while get_origin(klass) in _UNION_ORIGINS:
        args = [a for a in get_args(klass) if a is not type(None)]
        if len(args) != 1:
            break
        klass = args[0]
    return klass


def fromdict(klass: type, d: Union[Mapping, List], warn_missing_fields=True):
    """
    Recursively convert a dictionary to a dataclass instance, if applicable.
    https://stackoverflow.com/a/54769644
    https://gist.github.com/gatopeich/1efd3e1e4269e1e98fae9983bb914f22
    """

    # A missing/null value stays null regardless of the annotated type. Without
    # this, deserialising a database whose optional dataclass fields are None
    # (e.g. sekai_user_data on a fresh cache) would call the dataclass with no
    # arguments and raise. Pickle never hit this because it stored None directly.
    if d is None:
        return None

    klass = _unwrap_optional(klass)
    if get_origin(klass) in _UNION_ORIGINS:
        # A union of several real types: its members are alternatives, not
        # container type arguments, so there is nothing to convert against.
        return d

    def ensure_iterable(d):
        if isinstance(d, Mapping):
            return d
        if hasattr(d, "__dict__"):
            return d.__dict__
        return dict()

    def check_field(key, fields):
        if not key in fields:
            if warn_missing_fields:
                logger.error(f"Field {key} of type {type(d[key])} not found in {klass}")
            return False
        return True

    if is_dataclass(klass):
        fieldtypes = {f.name: f.type for f in fields(klass)}
        d = ensure_iterable(d)
        return klass(
            **(
                {
                    f: fromdict(fieldtypes[f], d[f], warn_missing_fields)
                    for f in d
                    if check_field(f, fieldtypes)
                }
            )
        )
    args = get_args(klass)
    if isinstance(d, list) and args:
        return [fromdict(args[0], di, warn_missing_fields) for di in d]
    if isinstance(d, dict) and len(args) >= 2:
        return {k: fromdict(args[1], v, warn_missing_fields) for k, v in d.items()}
    return d


from requests import Session, Response, HTTPError
from requests.structures import CaseInsensitiveDict
from msgpack import unpackb, packb

from sssekai import __version__, __version_tuple__
from sssekai.unity import sssekai_get_unity_version
from sssekai.crypto.APIManager import decrypt, encrypt, get_keyset


@dataclass
class AbCacheConfig(_RedactsSecrets):
    _secret_fields = ("auth_credential",)

    app_region: str
    app_version: str
    app_platform: str
    app_hash: str

    # JWT token for JP/EN, Base64 encoded JWT token for ROW
    auth_credential: str = field(default=None, repr=False)

    row_ab_version: str = None  # Override AB version in url for ROW

    asset_host: str = None  # Override AssetBundle host for EN/JP
    asset_version: str = None  # Override AssetBundle version for EN/JP
    asset_hash: str = None  # Override AssetBundle hash for EN/JP

    version: Tuple[int, int, int] = (0, 0, 0)  # Internal versioning

    @property
    def auth_jwt(self) -> str:
        if self.app_region in REGION_JP_EN:
            return self.auth_credential
        else:
            try:
                return b64decode(self.auth_credential).decode()
            except:
                return None

    @property
    def auth_jwt_payload(self) -> dict:
        if not self.auth_jwt:
            return {}
        header, payload, signature = self.auth_jwt.split(".")
        return json.loads(b64decode(payload + "=="))

    @property
    def auth_userID(self) -> str:
        return self.auth_jwt_payload.get("userId", None)

    @property
    def auth_available(self):
        return self.auth_userID is not None

    @property
    def cache_version(self):
        return getattr(self, "version", (0, 0, 0))

    @property
    def cache_version_string(self):
        return "%s.%s.%s" % self.cache_version if self.cache_version else "pre-0.5.17"

    @property
    def is_up_to_date(self):
        return self.cache_version == __version_tuple__

    @property
    def need_client_header_update(self):
        if self.app_region in REGION_JP_EN:
            if self.app_region in {"jp"}:
                return not (self.asset_hash and self.asset_host and self.asset_version)
            else:
                return not (self.asset_hash and self.asset_version)
        return False


@dataclass
class AbCacheEntry(dict):
    bundleName: str
    cacheFileName: str
    cacheDirectoryName: str
    hash: str
    category: str
    crc: int
    fileSize: int
    dependencies: List[str]
    isBuiltin: bool
    isRelocate: Optional[bool] = None  # Added in JP 5.4.0
    paths: Optional[List[str]] = None  # Removed in ROW
    # ROW only
    md5Hash: Optional[str] = None
    downloadPath: Optional[str] = None


@dataclass
class AbCacheIndex(dict):
    version: str
    os: Optional[str] = None  # Undefined in ROW
    bundles: Mapping[str, AbCacheEntry] = None


# DS for the game's APIs
# There're *plenty* differences across regions. The implementations here
#   - Contains all the fields, even if they're not used in all regions
#   - Only the fields that are common across regions are non Optional[T]
@dataclass
class SekaiAppVersion:
    systemProfile: str
    appVersion: str
    multiPlayVersion: str
    appVersionStatus: str
    assetVersion: str
    # These are sadly removed from 3.5.0 (JP)
    dataVersion: Optional[str] = None
    appHash: Optional[str] = None
    assetHash: Optional[str] = None


@dataclass
class SekaiSystemData:
    serverDate: int
    # These are all undefined in ROW
    timezone: Optional[str] = None
    profile: Optional[str] = None
    maintenanceStatus: Optional[str] = None
    appVersions: Optional[List[SekaiAppVersion]] = None

    @cached_property
    def app_version_dict(self):
        return {av.appVersion: av for av in self.appVersions or []}


@dataclass
class SekaiGameVersionData:
    profile: str
    assetbundleHostHash: str
    domain: str


@dataclass
class SekaiUserRegistrationData:
    userId: int
    # JP/EN only
    signature: Optional[str] = None
    platform: Optional[str] = None
    deviceModel: Optional[str] = None
    operatingSystem: Optional[str] = None
    registeredAt: Optional[int] = None


@dataclass
class SekaiUserData(_RedactsSecrets):
    _secret_fields = ("credential", "sessionToken")

    userRegistration: SekaiUserRegistrationData
    # JP/EN Only
    credential: Optional[str] = field(default=None, repr=False)
    updatedResources: Optional[dict] = None
    # ROW
    sessionToken: Optional[str] = field(default=None, repr=False)

    @property
    def user_credentials(self):
        return self.credential or self.sessionToken


@dataclass
class SekaiUserAuthData(_RedactsSecrets):
    _secret_fields = ("sessionToken",)

    sessionToken: str = field(repr=False)
    appVersion: str
    multiPlayVersion: str
    dataVersion: str
    assetVersion: str

    # JP/EN only
    removeAssetVersion: Optional[str] = None
    assetHash: Optional[str] = None

    appVersionStatus: Optional[str] = None

    # JP/EN only
    isStreamingVirtualLiveForceOpenUser: Optional[bool] = None
    deviceId: Optional[str] = None
    updatedResources: Optional[dict] = None
    suiteMasterSplitPath: Optional[list] = None
    obtainedBondsRewardIds: Optional[list] = None  # JP 4.0+

    # ROW
    cdnVersion: Optional[int] = None
    configs: Optional[List[dict]] = None


class RedactedHeaders(dict):
    """Cached request headers (X-Session-Token, CloudFront Cookie, ...).
    Shows only a count in repr, also after `dataclasses.asdict`."""

    def __repr__(self):
        return "<headers: %d values>" % len(self)

    def copy(self):
        return RedactedHeaders(self)


class RedactedSessionHeaders(CaseInsensitiveDict):
    """`AbCache.headers` replacement that shows only a count in repr. Values
    stay plain str so requests sends the real tokens."""

    def __repr__(self):
        return "<headers: %d values>" % len(self)

    def copy(self):
        return RedactedSessionHeaders(self)


@dataclass
class SSSekaiDatabase:
    config: AbCacheConfig = None
    cached_headers: dict = field(default_factory=RedactedHeaders)

    sekai_user_data: SekaiUserData = None
    sekai_user_auth_data: SekaiUserAuthData = None
    sekai_abcache_index: AbCacheIndex = None
    sekai_system_data: SekaiSystemData = None
    sekai_gameversion_data: SekaiGameVersionData = None

    def __setattr__(self, name, value):
        # Covers __init__ (fromdict() on cache load) and save().
        if (
            name == "cached_headers"
            and isinstance(value, Mapping)
            and not isinstance(value, RedactedHeaders)
        ):
            value = RedactedHeaders(value)
        super().__setattr__(name, value)

    def reset(self):
        self.sekai_user_data = None
        self.sekai_user_auth_data = None
        self.sekai_abcache_index = None
        self.sekai_system_data = None
        self.sekai_gameversion_data = None


# Cache file format.
#
# The cache was historically written with ``pickle``. Loading a pickle from an
# untrusted source (a shared ``abcache.db``, an ``--db``/``--download-filter-
# cache-diff`` path, or a remote URL opened via fsspec) executes arbitrary code
# during unpickling -- CWE-502. The cache holds only plain data (dataclasses,
# dicts, lists, scalars), so it is serialised with msgpack instead, and legacy
# pickle files are refused rather than unpickled.
CACHE_MAGIC = b"SSSKCACHE"
CACHE_FORMAT_VERSION = 1


class UnsupportedCacheFormatError(Exception):
    """Raised when a cache file is not a format this version can safely load.

    This includes the legacy pickle format: it is refused, never unpickled.
    The abcache is fully regenerable, so callers rebuild it from scratch.
    """


def _serialize_database(database: "SSSekaiDatabase") -> bytes:
    body = packb(asdict(database), use_bin_type=True)
    return CACHE_MAGIC + bytes([CACHE_FORMAT_VERSION]) + body


def _deserialize_database(data: bytes) -> "SSSekaiDatabase":
    # A pickle protocol 2+ stream starts with 0x80; protocol 0/1 start with a
    # printable opcode. Our files always start with CACHE_MAGIC, so anything
    # that does not is treated as legacy/unknown and refused without decoding.
    if not data.startswith(CACHE_MAGIC):
        raise UnsupportedCacheFormatError(
            "Cache file is not in sssekai's msgpack format "
            "(likely a legacy pickle cache). Refusing to load it; "
            "delete the cache file and let sssekai rebuild it."
        )
    if len(data) <= len(CACHE_MAGIC):
        raise UnsupportedCacheFormatError("Cache file is truncated (no format version).")
    version = data[len(CACHE_MAGIC)]
    if version != CACHE_FORMAT_VERSION:
        raise UnsupportedCacheFormatError(
            "Unsupported cache format version %d (this build writes %d)."
            % (version, CACHE_FORMAT_VERSION)
        )
    body = data[len(CACHE_MAGIC) + 1 :]
    # Any malformed-but-recognised input is reported as UnsupportedCacheFormatError
    # rather than leaking a lower-level exception (IndexError, msgpack ValueError,
    # schema mismatch) that a caller might mishandle.
    try:
        raw = unpackb(body, raw=False, strict_map_key=False)
    except Exception as e:
        raise UnsupportedCacheFormatError("Cache body is corrupt: %s" % e) from e
    if not isinstance(raw, dict):
        raise UnsupportedCacheFormatError("Cache body is not a database object.")
    try:
        database = fromdict(SSSekaiDatabase, raw, warn_missing_fields=False)
    except Exception as e:
        raise UnsupportedCacheFormatError(
            "Cache body does not match the database schema: %s" % e
        ) from e
    if not isinstance(database, SSSekaiDatabase) or database.config is None:
        raise UnsupportedCacheFormatError("Cache is missing its config section.")
    # msgpack has no tuple type, so the internal version comes back as a list.
    if database.config.version is not None:
        database.config.version = tuple(database.config.version)
    return database


class AbCacheBundleNotFoundError(Exception):
    bundleName: str

    def __init__(self, bundleName: str):
        self.bundleName = bundleName
        super().__init__("Bundle not found: %s" % bundleName)


class AbCacheUserNotAuthenticatedError(Exception):
    pass


class AbCache(Session):
    database: SSSekaiDatabase

    @property
    def SEKAI_API_ENDPOINT(self):
        match self.config.app_region:
            case "jp":
                if self.database.sekai_gameversion_data:
                    url = self.database.sekai_gameversion_data.domain
                    url = url.replace(
                        "{0}", self.database.sekai_gameversion_data.profile
                    )
                    return "https://%s" % url
                return "https://production-game-api.sekai.colorfulpalette.org"
            case "en":
                return f"https://n-{self.SEKAI_API_PROFILE}-game-api.sekai-en.com"
            case "tw":
                return "https://mkovs-20004-cdn.bytedgame.com"
            case "kr":
                return "https://mkkorea-obt-prod01-cdn.bytedgame.com"
            case "cn":
                return "https://mkcn-prod-public-60001-1.dailygn.com"
            case _:
                raise NotImplementedError

    @property
    def SEKAI_API_GAMEVERSION_ENDPOINT(self):
        match self.config.app_region:
            case "jp":
                return "https://game-version.sekai.colorfulpalette.org"
            case "en":
                return "https://game-version.sekai-en.com"
            case _:
                raise NotImplementedError

    @property
    def SEKAI_ISSUE_ENDPOINT(self):
        match self.config.app_region:
            case "jp":
                return "https://issue.sekai.colorfulpalette.org"
            case _:
                raise NotImplementedError

    @property
    def SEKAI_AB_ROW_CDN(self):
        match self.config.app_region:
            case "tw":
                return "https://lf16-mkovscdn-sg.bytedgame.com/obj/sf-game-alisg/gdl_app_5245"
            case "kr":
                return (
                    "https://lf19-mkkr.bytedgame.com/obj/sf-game-alisg/gdl_app_292248"
                )
            case "cn":
                return "https://lf3-mkcncdn-tos.dailygn.com/obj/sf-game-lf/gdl_app_5236"
            case _:
                raise NotImplementedError

    @property
    def SEKAI_AB_ROW_PATH(self):
        match self.config.app_region:
            case "tw":
                return "online"
            case "kr":
                return "kr_online"
            case "cn":
                return "cn_online"
            case _:
                raise NotImplementedError

    @cached_property
    def SEKAI_AB_ROW_VERSION_NUMBER(self):
        url = f"{self.SEKAI_AB_ROW_CDN.replace('sf-game','rt-game')}"
        if self.config.app_region in {"cn"}:
            url = f"{url}/Mainland"
        else:
            url = f"{url}/Oversea"
        url = f"{url}/{self.SEKAI_AB_ROW_VERSION}/Release/{self.SEKAI_AB_ROW_PATH}/{self.SEKAI_APP_PLATFORM}/version"
        resp = self.request("GET", url)
        resp.raise_for_status()
        return int(resp.text)

    @property
    def SEKAI_AB_INFO_ENDPOINT(self):
        match self.config.app_region:
            case "jp":
                return f"https://{self.SEKAI_API_PROFILE}-{self.SEKAI_AB_HOST_HASH}-assetbundle-info.sekai.colorfulpalette.org/api/version/{self.SEKAI_ASSET_VERSION}/{self.SEKAI_AB_HASH}/os/{self.config.app_platform}"
            case "en":
                # `n` for what, exactly?                
                return f"https://n-{self.SEKAI_API_PROFILE}-{self.SEKAI_AB_HOST_HASH}-assetbundle-info.sekai-en.com/api/version/{self.SEKAI_ASSET_VERSION}/os/{self.config.app_platform}"
        if self.config.app_region in REGION_ROW:
            return f"{self.SEKAI_AB_ROW_CDN}/AssetBundle/{self.SEKAI_AB_ROW_VERSION}/Release/{self.SEKAI_AB_ROW_PATH}/{self.SEKAI_APP_PLATFORM}{self.SEKAI_AB_ROW_VERSION_NUMBER}/AssetBundleInfoNew.json"
        else:
            raise NotImplementedError

    @property
    def SEKAI_AB_ENDPOINT(self):
        match self.config.app_region:
            case "jp":
                return f"https://{self.SEKAI_API_PROFILE}-{self.SEKAI_AB_HOST_HASH}-assetbundle.sekai.colorfulpalette.org/"
            case "en":
                return f"https://n-{self.SEKAI_API_PROFILE}-{self.SEKAI_AB_HOST_HASH}-assetbundle.sekai-en.com/"
        if self.config.app_region in REGION_ROW:
            return f"{self.SEKAI_AB_ROW_CDN}/AssetBundle/{self.SEKAI_AB_ROW_VERSION}/Release/{self.SEKAI_AB_ROW_PATH}/"
        else:
            raise NotImplementedError

    def _update_request_headers(self):
        app_platform_names = {
            'ios':'iOS', 'android':'Android'
        }
        self.headers.update(
            {
                "Accept": "application/octet-stream",
                "Content-Type": "application/octet-stream",
                "Accept-Encoding": "deflate, gzip",
                "User-Agent": "UnityPlayer/%s" % sssekai_get_unity_version(),
                "X-Platform": app_platform_names.get(self.config.app_platform,self.config.app_platform),
                "X-DeviceModel": "sssekai/%s" % __version__,
                "X-OperatingSystem": app_platform_names.get(self.config.app_platform,self.config.app_platform),
                "X-Unity-Version": sssekai_get_unity_version(),
                "X-App-Version": self.SEKAI_APP_VERSION,
                "X-App-Hash": self.SEKAI_APP_HASH,
            }
        )

    @property
    def config(self):
        return self.database.config

    @config.setter
    def config(self, v):
        self.database.config = v

    @property
    def SEKAI_APP_VERSION(self):
        return self.config.app_version

    @property
    def SEKAI_AB_ROW_VERSION(self):
        return self.config.row_ab_version or self.SEKAI_APP_VERSION

    @property
    def SEKAI_APP_PLATFORM(self):
        return self.config.app_platform

    @property
    def SEKAI_APP_HASH(self):
        return self.config.app_hash

    @property
    def SEKAI_ASSET_VERSION(self):
        return (
            self.config.asset_version
            or self.database.sekai_system_data.app_version_dict[
                self.SEKAI_APP_VERSION
            ].assetVersion
        )

    @property
    def SEKAI_AB_HASH(self):
        return self.config.asset_hash or self.database.sekai_user_auth_data.assetHash

    @property
    def SEKAI_AB_HOST_HASH(self):
        return (
            self.config.asset_host
            or self.database.sekai_gameversion_data.assetbundleHostHash
        )

    @property
    def SEKAI_API_PROFILE(self):
        if self.database.sekai_gameversion_data:
            return self.database.sekai_gameversion_data.profile
        return "production"

    @property
    def SEKAI_API_SYSTEM_DATA(self):
        return self.SEKAI_API_ENDPOINT + "/api/system"

    @property
    def SEKAI_API_USER(self):
        return self.SEKAI_API_ENDPOINT + "/api/user"

    @property
    def SEKAI_USERID(self):
        return self.config.auth_userID or (
            self.database.sekai_user_data.userRegistration.userId
            if self.database.sekai_user_data
            else None
        )

    @property
    def SEKAI_CREDENTIAL(self):
        """Keyed in SEKAI_API_USER responses. `accessToken` in ROW servers, `credential` in JP/EN."""
        return self.config.auth_credential or (
            self.database.sekai_user_data.credential
            if self.database.sekai_user_data
            else None
        )

    @property
    def is_authenticated(self):
        return self.database.sekai_user_auth_data is not None

    def raise_for_auth(self, *args):
        if not self.is_authenticated:
            raise AbCacheUserNotAuthenticatedError(*args)

    @property
    def SEKAI_API_USER_AUTH(self):
        if self.config.app_region in REGION_JP_EN:
            assert self.SEKAI_USERID, "User ID must be available"
            return f"{self.SEKAI_API_USER}/{self.SEKAI_USERID}/auth"
        else:
            # For ROW this is the endpoint that retrives SEKAI_API_USER level data as well
            return f"{self.SEKAI_API_USER}/auth"

    @property
    def SEKAI_API_USER_SUITE(self):
        self.raise_for_auth()
        return f"{self.SEKAI_API_ENDPOINT}/api/suite/user/{self.SEKAI_USERID}"

    @property
    def SEKAI_API_MASTER_SUITE_URLS(self) -> List[str]:
        match self.config.app_region:
            case "jp":
                self.raise_for_auth()
                return [
                    f"{self.SEKAI_API_ENDPOINT}/api/{path}"
                    for path in self.database.sekai_user_auth_data.suiteMasterSplitPath
                ]
            case "en":
                self.raise_for_auth()
                return [
                    f"{self.SEKAI_API_ENDPOINT}/api/{path}"
                    for path in self.database.sekai_user_auth_data.suiteMasterSplitPath
                ]
        if self.config.app_region in REGION_ROW:
            self.raise_for_auth()
            return [f"{self.SEKAI_AB_ROW_CDN}/{self.SEKAI_AB_ROW_PATH}/master-data-{self.database.sekai_user_auth_data.cdnVersion}.info"]
        else:
            raise NotImplementedError

    @property
    def SEKAI_API_INFORMATION(self):
        return self.SEKAI_API_ENDPOINT + "/api/information"

    @property
    def SEKAI_AB_BASE_PATH(self):
        return f"{self.SEKAI_ASSET_VERSION}/{self.SEKAI_AB_HASH}/{self.config.app_platform}/"

    @property
    def SEKAI_ISSUE_SIGNATURE_ENDPOINT(self):
        return self.SEKAI_ISSUE_ENDPOINT + "/api/signature"

    @property
    def abcache_index(self):
        return self.database.sekai_abcache_index

    def _keyset(self, url: str):
        """APIManager keyset for a request/response URL."""
        cdn = False
        if self.config.app_region == "cn":
            cdn = not url.startswith(self.SEKAI_API_ENDPOINT)
        return get_keyset(self.config.app_region, self.config.app_version, cdn=cdn)

    def request_packed(self, method: str, url: str, data: dict = None, **kwargs):
        """Send a request with packed data. Data will be packed and encrypted before sending.

        Args:
            method (str): HTTP method
            url (str): URL
            data (dict, optional): Payload data. Defaults to None.

        Returns:
            Response: Response object
        """
        self._update_request_headers()
        if data is not None:
            # XXX: packb() does not cover all cases.
            #
            # Python msgpack implementation doesn't really support variadic float precision within a single pack.
            # This generally shouldn't be an issue if the upstream unpacking routine is type-agnostic since
            # the type is described in the packed binary as per the spec.
            #
            # However, if the upstream implementation is not type-agnostic, it WILL lead to issues.
            # While most respect the type opcodes (e.g. msgpack-c, msgpack-python, msgpack in Golang), some implementations (e.g. MessagePack-CSharp) disregards
            # them altogether when concrete (C#) types are provided. And will raise an exception in such cases when a double is encoded in the place of a float.
            # See also:
            #   https://github.com/mos9527/sssekai/issues/47#issuecomment-3150827990
            #
            # Thus `use_single_float=True` is used to cover and only cover single precision cases. 
            # In the *current* API seen in the game binary, this is fine. And in AbCache's case floats are not at all used.
            # But this may change in the future, in which case consult the following issues:
            #   https://github.com/msgpack/msgpack-python/issues/326
            data = packb(data, use_single_float=True)
            data = encrypt(data, self._keyset(url))
        resp = self.request(method=method, url=url, data=data, **kwargs)
        if 400 <= resp.status_code < 600:
            logger.error(f"{method} {url} {resp.status_code}")
            try:  # log the error message provided by the API.
                content = self.response_to_dict(resp)
                logger.error("response=%s" % content)
            except:
                logger.error("response=%s" % resp.content)
            logger.error(
                "Unexpected server-side error. Report issues at https://github.com/MetaSekaiLab/sssekai/issues."
            )
            resp.raise_for_status()
        return resp

    def response_to_dict(self, resp: Response, **kwargs):
        """Decrypt and unpack a response content to a dictionary.

        Args:
            resp (Response): Response object
            **kwargs: Additional arguments for MessagePack unpackb

        Returns:
            dict: Decrypted and unpacked data
        """
        data = decrypt(resp.content, self._keyset(resp.url))
        data = unpackb(data, **kwargs)
        return data

    def _update_user_auth_data(self):
        if self.config.auth_available:
            logger.debug("Updating user auth data")
            if self.config.app_region in REGION_JP_EN:
                resp = self.request_packed(
                    "PUT",
                    self.SEKAI_API_USER_AUTH,
                    data={"credential": self.SEKAI_CREDENTIAL, "deviceId": None},
                )
            else:
                resp = self.request_packed(
                    "POST",
                    self.SEKAI_API_USER_AUTH,
                    data={
                        "accessToken": self.SEKAI_CREDENTIAL,
                        "deviceId": None,
                        "userID": 0,
                    },
                )
            data = self.response_to_dict(resp)
            self.database.sekai_user_auth_data = fromdict(
                SekaiUserAuthData, data, False
            )
            if self.config.app_region in REGION_ROW:
                self.database.sekai_user_data = fromdict(SekaiUserData, data, False)
        else:
            logger.warning(
                "No valid auth credential provided. User auth data will not be updated."
            )

    def _update_system_data(self):
        logger.debug("Updating system data")
        resp = self.request_packed("GET", self.SEKAI_API_SYSTEM_DATA)
        data = self.response_to_dict(resp)
        self.database.sekai_system_data = fromdict(SekaiSystemData, data)

    def _update_gameversion_data(self):
        if self.config.app_region in REGION_JP_EN:
            logger.debug("Updating game version data")
            resp = self.request_packed(
                "GET",
                self.SEKAI_API_GAMEVERSION_ENDPOINT
                + "/"
                + self.SEKAI_APP_VERSION
                + "/"
                + self.SEKAI_APP_HASH,
            )
            data = self.response_to_dict(resp)
            self.database.sekai_gameversion_data = fromdict(SekaiGameVersionData, data)

    def __init__(self, config: Optional[AbCacheConfig] = None):
        super().__init__()
        # Keep the session/cookie tokens copied in by load() and
        # update_signatures() out of repr(cache.headers) and vars(cache).
        self.headers = RedactedSessionHeaders(self.headers)
        self.database = SSSekaiDatabase()
        self.config = config or AbCacheConfig(
            "unknown", "unknown", "unknown", "unknown"
        )
        self.config.version = __version_tuple__

    def update_client_headers(self):
        """Authenticate the user and update client headers."""
        logger.debug("Updating metadata")
        logger.debug("Set config: %s" % self.config)
        try:
            self.update_signatures()
            self._update_gameversion_data()
            self._update_system_data()
        except HTTPError as e:
            logger.error("Signature update failure: %s" % e)
            raise e
        if self.config.app_region in REGION_JP_EN:
            version_newest = self.database.sekai_system_data.appVersions[-1]
            logger.debug("Newest App version: %s" % version_newest)
            if version_newest.appVersion != self.SEKAI_APP_VERSION:
                logger.warning("App version mismatch. This may cause issues.")
        self._update_user_auth_data()
        if self.is_authenticated:
            self.headers.update(
                {
                    "X-Data-Version": self.database.sekai_user_auth_data.dataVersion,
                    "X-Asset-Version": self.database.sekai_user_auth_data.assetVersion,
                    "X-Session-Token": self.database.sekai_user_auth_data.sessionToken,
                }
            )
        return self.headers

    def update_abcache_index(self) -> AbCacheIndex:
        """Update the AssetBundle Index."""
        logger.debug("Updating Assetbundle index")
        if self.config.app_region in REGION_JP_EN:
            logger.info("Sekai AssetBundle version: %s" % self.SEKAI_ASSET_VERSION)
            if self.config.app_region in {"jp"}:
                logger.info("Sekai AssetBundle host hash: %s" % self.SEKAI_AB_HOST_HASH)
        resp = self.request_packed("GET", self.SEKAI_AB_INFO_ENDPOINT)
        data = self.response_to_dict(resp)
        self.database.sekai_abcache_index = fromdict(AbCacheIndex, data)
        return self.database.sekai_abcache_index

    def update_signatures(self):
        """Update client signatures. Only required for JP for the initial setup.
        After which the game would cache the signature/cookies."""
        if self.config.app_region in {"jp"}:
            logger.debug("Updating signatures")
            # XXX: Clear all cookies, it 403s otherwise. Does this trigger a rate limit/expiry check since our session would be tracked?
            self.headers["Cookie"] = ""
            self.cookies.clear()
            resp = self.request_packed("POST", self.SEKAI_ISSUE_SIGNATURE_ENDPOINT)
            self.headers["Cookie"] = resp.headers["Set-Cookie"]
            # HACK: Per RFC6265, Cookies should not be visible to subdomains since it's not set with Domain attribute (https://github.com/psf/requests/issues/2576)
            # But the other endpoints uses it nontheless. So we have to set it manually.

    def update(self):
        """Update the cache with the latest AssetBundle Index data from the server.

        NOTE:
            AbCache should have been initialized with a valid config before calling this method.
            Please refer to `update_client_headers` for more information.
        """
        self.update_client_headers()
        self.update_abcache_index()

    def save(self, f: BinaryIO):
        self._update_request_headers()
        # Store a plain dict: requests' CaseInsensitiveDict is not msgpack-able.
        self.database.cached_headers = dict(self.headers)
        self.database.config.version = __version_tuple__
        logger.info("Saving cache: %s" % self)
        f.write(_serialize_database(self.database))

    def load(self, f: BinaryIO):
        logger.info("Loading cache")
        self.database = _deserialize_database(f.read())
        if not self.database.config.is_up_to_date:
            logger.warning(
                "Cache is outdated (cache: %s, current: %s). It's HIGHLY recommended to update the cache to avoid issues."
                % (self.database.config.cache_version_string, __version__)
            )
        self.headers.update(self.database.cached_headers or {})
        logger.info("Cache loaded: %s" % self)

    @staticmethod
    def from_file(f: BinaryIO):
        cache = AbCache()
        cache.load(f)
        return cache

    def __repr__(self) -> str:
        # The id keeps two caches apart when they differ only in hidden
        # credentials: fsspec keys filesystem instances (including chained and
        # config-supplied ones) by str() of their arguments.
        bundles = (
            len(self.abcache_index.bundles) if self.abcache_index is not None else "N/A"
        )
        return f"AbCache(config={self.config} bundles={bundles} id={id(self):#x})"

    def get_entry_by_bundle_name(self, bundleName: str) -> AbCacheEntry:
        return self.abcache_index.bundles.get(bundleName, None)

    def get_entry_download_url(self, entry: AbCacheEntry):
        if self.config.app_region in REGION_JP_EN:
            return self.SEKAI_AB_ENDPOINT + self.SEKAI_AB_BASE_PATH + entry.bundleName
        else:
            # https://github.com/mos9527/sssekai/issues/28
            return self.SEKAI_AB_ENDPOINT + entry.downloadPath + "/" + entry.bundleName

    def get_or_update_dependency_tree_flatten(self, bundleName: str, deps: set = None):
        """Get a flattened set of asset dependency bundle names (including itself) for a given entry.

        Returned order is topologically sorted.

        if 'deps' is provided, it will be used as the initial set of dependencies.
        """
        deps = deps or set()

        def dfs(bundleName):
            for dep in self.abcache_index.bundles[bundleName].dependencies:
                if dep not in deps:
                    dfs(dep)
                    deps.add(dep)

        dfs(bundleName)
        deps.add(bundleName)
        return deps
