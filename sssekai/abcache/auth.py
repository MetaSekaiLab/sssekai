from . import AbCache, SekaiUserData, fromdict
from logging import getLogger

logger = getLogger(__name__)


def register_as_anonymous_user_sega(cache: AbCache) -> SekaiUserData:
    """Registers an anonymous account on SEGA servers, and writes relavant data to the AbCacheobject.

    Args:
        cache: The AbCache object to write the user data to.

    Returns:
        SekaiUserData: The user data object.
    """
    logger.info("Registering user data")
    # https://github.com/mos9527/sssekai/issues/31
    cache._update_request_headers()
    cache.update_signatures()
    payload = {
        "platform": cache.headers["X-Platform"],
        "deviceModel": cache.headers["X-DeviceModel"],
        "operatingSystem": cache.headers["X-OperatingSystem"],
    }
    resp = cache.request_packed("POST", cache.SEKAI_API_USER, data=payload)
    data = cache.response_to_dict(resp)
    cache.config.auth_credential = data["credential"]
    logger.info("Success. User ID=%s" % cache.config.auth_userID)
    # Store the dataclass, not the raw response: the credential in a plain
    # dict would print in full, and attribute access (SEKAI_CREDENTIAL) fails.
    cache.database.sekai_user_data = fromdict(SekaiUserData, data)
    return cache.database.sekai_user_data
