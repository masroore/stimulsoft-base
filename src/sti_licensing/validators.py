"""Validators: StiLicenseKeyValidator, StiLicense.IsValidLicenseKey /
IsValidUserName, StiTrialLicenseValidator and StiTrialState, ported from
Stimulsoft.Base 2026.3.2. The RSA moduli are the public verification keys
hardcoded in the assembly (public material only: they can verify, never
mint, vendor-signed keys)."""
from __future__ import annotations

import hashlib
import math
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa

from .models import StiLicenseKey, StiLicenseProduct, StiTrialLicenseKey
from .products import (
    CLOUD_IDENTS,
    DASHBOARDS_IDENTS,
    NET_FRAMEWORK_IDENTS,
    REPORTS_IDENTS,
    STI_VERSION_CREATED,
    ULTIMATE_IDENT,
    WEB_FRAMEWORK_IDENTS,
)

# StiLicense.IsValidLicenseKey: signature-length -> (modulus, hash), plus
# the assembly-identity gate typeof(StiLicense).AssemblyQualifiedName must
# contain this public key token (environmental precondition for the port).
EXPECTED_PUBLIC_KEY_TOKEN = "73df5cf8c5255bdd"

VENDOR_FULL_PROFILES: dict[int, list[tuple[str, str]]] = {
    512: [
        ("y42jdVPc7Yu5E04O+OT6mxLrv1RpLsm3icCeK99Amx5D8bEzziHZd8FJgShNptedlMfPIWKpb+PIa8QFBpibZaU+F+sOv/jRXUqv6AlZ53sH9fecMmLO0fxnVjruY7OAwhq9ari/CNUWZjGBYsndkm9t3tvj3pffNB1m1khGln3EpstGTad68bMgRoatmP8LMSZuRtWNaLWpBruInc3Yh4m4cZjBXBIuK9Pk+e1N714dvLaiWUv6eeXcwcH+0Jf5oS8CqXwKjA9cKYfw2LkTtGcS67oEAwA+bI3fExvMcfpcDZ/lZ0balbIQhQhoh9gK5ivVvAKeHnByjU2ef9zkSZFBY8YFY6PnTu1u2L1Ec2lRdGrd86QxU/Wqz/V4FTM/dDajZeP1i1tCbyRUBT9JU/WENiEZ8jtAOC3YVuW6u6WGg03dJIk+KZQoWA44GlQwut+IASG9yMLLniEHhK9cKZI46CWEGa0MFYXQNK0rpYBE67WLqzJ6sojOkQhuDNSnLpa2koUC1OOg3SGMSAncmG5Lqe6zJBPXywD3sidSE9MiMbY9UtrV9V3OpKeeilFHiy2zgg1DzKMoTb3cQZrF1Ot9zAUYtZLqa2atQqw/yB4AObl7va9IqbEjaHcWK7WELTTd7dq3eD64+R/4TWtcDt8Jpc0oMuoiFLOsLS6/qOk=",
         "SHA256"),
    ],
    128: [
        ("iyWINuM1TmfC9bdSA3uVpBG6cAoOakVOt+juHTCw/gxz/wQ9YZ+Dd9vzlMTFde6HAWD9DC1IvshHeyJSp8p4H3qXUKSC8n4oIn4KbrcxyLTy17l8Qpi0E3M+CI9zQEPXA6Y1Tg+8GVtJNVziSmitzZddpMFVr+6q8CRi5sQTiTs=",
         "SHA1"),
    ],
}
VENDOR_TRIAL_MODULUS_B64 = (
    "rTHByuWQCdtPsOe8KZuhQ/gwycyFPwRKJd8aIPvok2X/KnXv5qLtIzhK61jp/tYBILTe80qenRJ4eGEAvpWnzBtwfUhrCT4UZX6Z3AqKnDbEhhrulZPbJx1CJrSnRA+Y/5/i4At+rnkSiIKRkOC92S09WHl+YRg08cBJh5fdUUl5IzBfzkztcrwpGT7YxcZCNSxSRpzrHLsPV+7rEhgsGrigX2H0vlddWrt17JCShP9W4suvg4ylENSTXJWcf+3Fzveysdsk36EXG+Gyl0F+zoz+8ZYBidhGauuFdTTLzMdbWaNAGYezjkCyrazIsu6efmp/Ripc/eKRZRgXDdAbbQ=="
)


def rsa_verify(modulus_b64: str, hash_name: str, data: bytes,
               signature: bytes) -> bool:
    """RSA.Create().VerifyData(data, sig, hash, RSASignaturePadding.Pkcs1)."""
    n = int.from_bytes(__import__("base64").b64decode(modulus_b64), "big")
    pub = rsa.RSAPublicNumbers(65537, n).public_key()
    algo = hashes.SHA256() if hash_name == "SHA256" else hashes.SHA1()
    try:
        pub.verify(signature, data, asym_padding.PKCS1v15(), algo)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# StiLicense static checks
# ---------------------------------------------------------------------------
def is_valid_license_key(key: StiLicenseKey | None) -> bool:
    """StiLicense.IsValidLicenseKey. The .NET original additionally requires
    the running assembly to carry PublicKeyToken=73df5cf8c5255bdd; that is
    an environmental property of the host, not of the key."""
    try:
        if key is None or key.signature is None:
            return False
        check_bytes = key.get_check_bytes()
        signature = key.get_signature_bytes()
        candidates = VENDOR_FULL_PROFILES.get(len(signature))
        if not candidates:
            return False
        for modulus_b64, hash_name in candidates:
            if rsa_verify(modulus_b64, hash_name, check_bytes, signature):
                return True
        return False
    except Exception:
        return False


def is_valid_user_name(user_name: str | None,
                       blacklist: set[str] | None) -> bool:
    """StiLicense.IsValidUserName: non-blank, and MD5 of the trimmed,
    lower-invariant name absent from the Maps.data hash set."""
    if user_name is None or not user_name.strip():
        return False
    if blacklist is None:
        return False
    try:
        digest = hashlib.md5(
            user_name.strip().lower().encode("utf-8")).hexdigest()
        return digest not in blacklist
    except Exception:
        return False


# ---------------------------------------------------------------------------
# StiLicenseKeyValidator (internal statics, all mirrored)
# ---------------------------------------------------------------------------
def _valid_products(key: StiLicenseKey | None) -> list[StiLicenseProduct]:
    if key is not None and key.signature is not None and key.products is not None:
        return key.products
    return []


def is_valid_on_web_framework(key: StiLicenseKey | None) -> bool:
    return any(p.expiration_date.ms > _version_created_ms()
               and p.ident in WEB_FRAMEWORK_IDENTS
               for p in _valid_products(key))


def is_valid_on_net_framework(key: StiLicenseKey | None) -> bool:
    return any(p.expiration_date.ms > _version_created_ms()
               and p.ident in NET_FRAMEWORK_IDENTS
               for p in _valid_products(key))


def is_valid_on_any_platform(key: StiLicenseKey | None) -> bool:
    return any(p.expiration_date.ms > _version_created_ms()
               for p in _valid_products(key))


def is_trial(key: StiLicenseKey | None) -> bool:
    if key is not None and key.signature is not None and key.products is not None:
        return not key.products
    return True


def is_valid(ident: int, key: StiLicenseKey | None) -> bool:
    return any(p.expiration_date.ms > _version_created_ms()
               and (p.ident == ident or p.ident == ULTIMATE_IDENT)
               for p in _valid_products(key))


def is_valid_on_forms(key: StiLicenseKey | None) -> bool:
    forms_idents = {ULTIMATE_IDENT} | {
        __import__("sti_licensing.products", fromlist=["x"])
        .STI_PRODUCT_IDENT_VALUES[n]
        for n in ("FormsWeb", "BICloud", "BIDesigner")}
    return any(p.expiration_date.ms > _version_created_ms()
               and p.ident in forms_idents
               for p in _valid_products(key))


def _version_created_ms() -> int:
    from .jsonnet import UNIX_EPOCH
    return int((STI_VERSION_CREATED - UNIX_EPOCH).total_seconds() * 1000)


# ---------------------------------------------------------------------------
# StiTrialLicenseValidator
# ---------------------------------------------------------------------------
def trial_is_valid_period(key: StiTrialLicenseKey | None) -> bool:
    if key is None:
        return False
    start_default = key.start_date is None or key.start_date.ms == MS_EPOCH_MS
    end_default = key.end_date is None or key.end_date.ms == MS_EPOCH_MS
    if start_default or end_default:
        return False
    if key.start_date.ms >= key.end_date.ms:
        return False
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    if key.start_date.ms > now_ms + 7 * 86_400_000:
        return False
    return True


def trial_is_valid_signature(key: StiTrialLicenseKey | None) -> bool:
    if key is None or not key.signature:
        return False
    try:
        return rsa_verify(VENDOR_TRIAL_MODULUS_B64, "SHA256",
                          key.get_check_bytes(), key.get_signature_bytes())
    except Exception:
        return False


def trial_is_valid(key: StiTrialLicenseKey | None) -> bool:
    return trial_is_valid_period(key) and trial_is_valid_signature(key)


MS_EPOCH_MS = -62135596800000  # /Date(-62135596800000)/ == 0001-01-01


# ---------------------------------------------------------------------------
# StiTrialState
# ---------------------------------------------------------------------------
SILENT_TO_REMINDER_DAYS = 30
REMINDER_TO_EXPIRED_DAYS = 45
REMINDER_WINDOW_DAYS = 15


def trial_get_phase(key: StiTrialLicenseKey | None,
                     usage_start_date: datetime | None = None,
                     now: datetime | None = None) -> str:
    """StiTrialState.GetPhase: with a trial key loaded, from EndDate;
    otherwise from the usage-store start date (30/45-day clock anchored on
    StiVersion.Created when the store is empty)."""
    now = now or datetime.now(timezone.utc)
    if key is None:
        start = usage_start_date or STI_VERSION_CREATED
        days = (now - start).days
        if days > REMINDER_TO_EXPIRED_DAYS:
            return "Expired"
        if days > SILENT_TO_REMINDER_DAYS:
            return "Reminder"
        return "Silent"
    if now >= key.end_date.to_datetime():
        return "Expired"
    if (key.end_date.to_datetime() - now) <= timedelta(days=REMINDER_WINDOW_DAYS):
        return "Reminder"
    return "Silent"


def trial_get_days_left(key: StiTrialLicenseKey | None,
                        usage_start_date: datetime | None = None,
                        now: datetime | None = None) -> int:
    """StiTrialState.GetDaysLeft: Ceil(TotalDays), clamped to 0."""
    now = now or datetime.now(timezone.utc)
    if key is None:
        start = usage_start_date or STI_VERSION_CREATED
        days = (now - start).days
        left = REMINDER_TO_EXPIRED_DAYS - days + 1
        return max(0, left)
    if now >= key.end_date.to_datetime():
        return 0
    return math.ceil((key.end_date.to_datetime() - now).total_seconds() / 86400)
