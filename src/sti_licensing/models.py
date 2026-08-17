"""Typed license-key object model: StiLicenseKey, StiLicenseProduct and
StiTrialLicenseKey, mirroring the .NET types member-for-member.

Serialization reproduces StiLicenseObject.SaveToString exactly:
members ordered by [JsonProperty(Order)], nulls dropped
(NullValueHandling.Ignore), enums written as defined names
(StringEnumConverter), DateTime as escaped /Date(ms)/ Microsoft dates,
byte[] as base64. GetCheckBytes follows the engine's Clone-then-null-
Signature normalization: the model is re-serialized, re-parsed and
serialized again without the Signature member.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone

from . import crypto
from .crypto import (
    FULL_STIK,
    CryptographicError,
    decrypt_from_string,
    encrypt_to_string,
    from_base64_string,
    to_base64_string,
    trial_deserialize,
    trial_serialize,
)
from .jsonnet import (
    MSDate,
    UNIX_EPOCH,
    dumps,
    loads,
)
from .products import (
    STI_PLAN_IDENT_NAMES,
    STI_PLAN_IDENT_VALUES,
    STI_PRODUCT_IDENT_NAMES,
    STI_PRODUCT_IDENT_VALUES,
)


def _local_today_ms() -> int:
    """DateTime.Today: local calendar date at midnight, Kind Unspecified,
    serialized as if UTC."""
    local_midnight = datetime.now().astimezone().replace(
        hour=0, minute=0, second=0, microsecond=0, tzinfo=timezone.utc)
    return int((local_midnight - UNIX_EPOCH).total_seconds() * 1000)


def _decode_enum(value, table_values: dict, table_names: dict):
    """StringEnumConverter.ReadJson: integer tokens pass through, string
    tokens resolve through the enum name table."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("boolean is not an enum token")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        if value in table_values:
            return table_values[value]
        lowered = {k.lower(): v for k, v in table_values.items()}
        if value.lower() in lowered:
            return lowered[value.lower()]
        try:
            return int(value, 10)
        except ValueError:
            raise ValueError(f"unknown enum name: {value!r}") from None
    raise ValueError(f"bad enum token: {value!r}")


def _encode_enum(value: int | None, table_names: dict):
    """StringEnumConverter.WriteJson: the defined name, or the raw number
    for unnamed values (obj.ToString('G') yields digits only then)."""
    if value is None:
        return None
    return table_names.get(value, value)


class StiLicenseProduct:
    """Two members, declaration order: ExpirationDate then Ident
    (no [JsonProperty(Order)] -> metadata order, both always written
    because DateTime/enum are non-nullable)."""

    __slots__ = ("expiration_date", "ident")

    def __init__(self, expiration_date: MSDate | None = None,
                 ident: int | None = None):
        self.expiration_date: MSDate = expiration_date or MSDate.dotnet_default()
        self.ident: int = ident if ident is not None else 0

    @staticmethod
    def from_json(data: dict) -> "StiLicenseProduct":
        product = StiLicenseProduct()
        raw_exp = data.get("ExpirationDate")
        if isinstance(raw_exp, MSDate):
            product.expiration_date = raw_exp
        product.ident = _decode_enum(data.get("Ident"),
                                     STI_PRODUCT_IDENT_VALUES,
                                     STI_PRODUCT_IDENT_NAMES) or 0
        return product

    def to_json(self) -> dict:
        return {
            "ExpirationDate": self.expiration_date,
            "Ident": _encode_enum(self.ident, STI_PRODUCT_IDENT_NAMES),
        }


class StiLicenseKey:
    """The 14-member full-license type. JSON order via [JsonProperty(Order)];
    StartDate/EndDate are DateTime? (dropped when null); the constructor
    defaults ActivationDate=DateTime.Today, Owner="", UserName=""."""

    PROPERTY_ORDER = (
        "ActivationDate", "Signature", "Owner", "UserName", "Products",
        "StartDate", "EndDate", "DeviceId", "PlanId", "ProductName",
        "ProductLogo", "ProductFavIcon", "ProductDescription", "ProductUrl",
    )

    def __init__(self):
        self.activation_date: MSDate = MSDate(_local_today_ms())
        self.signature: str | None = None
        self.owner: str = ""
        self.user_name: str = ""
        self.products: list[StiLicenseProduct] | None = None
        self.start_date: MSDate | None = None
        self.end_date: MSDate | None = None
        self.device_id: str | None = None
        self.plan_id: int | None = None
        self.product_name: str | None = None
        self.product_logo: bytes | None = None
        self.product_fav_icon: bytes | None = None
        self.product_description: str | None = None
        self.product_url: str | None = None

    # -- population (JsonConvert.PopulateObject semantics) ---------------
    @staticmethod
    def from_json(data: dict) -> "StiLicenseKey":
        # DefaultValueHandling.Populate: members missing from the JSON are
        # populated with their .NET defaults (default(T) / [DefaultValue]),
        # overriding the constructor -- value types become 0001-01-01.
        key = StiLicenseKey()
        key.activation_date = MSDate.dotnet_default()
        key.owner = ""
        key.user_name = ""
        raw = data.get("ActivationDate")
        if isinstance(raw, MSDate):
            key.activation_date = raw
        raw = data.get("Signature")
        if isinstance(raw, str):
            key.signature = raw
        raw = data.get("Owner")
        if isinstance(raw, str):
            key.owner = raw
        raw = data.get("UserName")
        if isinstance(raw, str):
            key.user_name = raw
        raw = data.get("Products")
        if isinstance(raw, list):
            key.products = [StiLicenseProduct.from_json(p if isinstance(p, dict) else {})
                            for p in raw]
        raw = data.get("StartDate")
        if isinstance(raw, MSDate):
            key.start_date = raw
        raw = data.get("EndDate")
        if isinstance(raw, MSDate):
            key.end_date = raw
        raw = data.get("DeviceId")
        if isinstance(raw, str):
            key.device_id = raw
        key.plan_id = _decode_enum(data.get("PlanId"),
                                   STI_PLAN_IDENT_VALUES, STI_PLAN_IDENT_NAMES)
        raw = data.get("ProductName")
        if isinstance(raw, str):
            key.product_name = raw
        for attr, prop in (("product_logo", "ProductLogo"),
                           ("product_fav_icon", "ProductFavIcon")):
            raw = data.get(prop)
            if isinstance(raw, str):
                setattr(key, attr, from_base64_string(raw))
        raw = data.get("ProductDescription")
        if isinstance(raw, str):
            key.product_description = raw
        raw = data.get("ProductUrl")
        if isinstance(raw, str):
            key.product_url = raw
        return key

    # -- serialization (SaveToString) ------------------------------------
    def to_json(self) -> dict:
        out = {}
        values = {
            "ActivationDate": self.activation_date,
            "Signature": self.signature,
            "Owner": self.owner,
            "UserName": self.user_name,
            "Products": None if self.products is None
            else [p.to_json() for p in self.products],
            "StartDate": self.start_date,
            "EndDate": self.end_date,
            "DeviceId": self.device_id,
            "PlanId": _encode_enum(self.plan_id, STI_PLAN_IDENT_NAMES),
            "ProductName": self.product_name,
            "ProductLogo": None if self.product_logo is None
            else to_base64_string(self.product_logo),
            "ProductFavIcon": None if self.product_fav_icon is None
            else to_base64_string(self.product_fav_icon),
            "ProductDescription": self.product_description,
            "ProductUrl": self.product_url,
        }
        for prop in self.PROPERTY_ORDER:
            value = values[prop]
            if value is None:  # NullValueHandling.Ignore
                continue
            out[prop] = value
        return out

    def save_to_string(self) -> str:
        return dumps(self.to_json())

    def save_to_bytes(self) -> bytes:
        return self.save_to_string().encode("utf-8")

    def clone(self) -> "StiLicenseKey":
        return self.load_from_string(self.save_to_string())

    # -- engine entry points ----------------------------------------------
    @staticmethod
    def load_from_string(json_text: str) -> "StiLicenseKey":
        return StiLicenseKey.from_json(loads(json_text))

    @staticmethod
    def get(key_text: str) -> "StiLicenseKey | None":
        """StiLicenseKey.Get(string): null for whitespace, raises on
        container/JSON failures like the .NET original."""
        if key_text is None or not key_text.strip():
            return None
        plaintext = decrypt_from_string(key_text)
        json_text = plaintext.decode("utf-8-sig")  # StreamReader BOM parity
        return StiLicenseKey.load_from_string(json_text)

    def encrypt_to_string(self) -> str:
        return encrypt_to_string(self.save_to_bytes())

    def get_check_bytes(self) -> bytes:
        cloned = self.clone()
        cloned.signature = None
        return cloned.save_to_bytes()

    def get_signature_bytes(self) -> bytes:
        if not self.signature:
            # Convert.FromBase64String(null) / empty -> engine throws
            raise ValueError("Signature is null or empty")
        return from_base64_string(self.signature)

    @property
    def is_server_license(self) -> bool:
        return self.plan_id is not None

    @property
    def is_product_license(self) -> bool:
        return bool(self.products)


class StiTrialLicenseKey:
    """UserName(Order=1), StartDate(2), EndDate(3), Signature(100).
    StartDate/EndDate are non-nullable DateTime: absent members load as
    0001-01-01 and are always written back out."""

    def __init__(self):
        self.user_name: str | None = None
        self.start_date: MSDate = MSDate.dotnet_default()
        self.end_date: MSDate = MSDate.dotnet_default()
        self.signature: str | None = None

    @staticmethod
    def from_json(data: dict) -> "StiTrialLicenseKey":
        key = StiTrialLicenseKey()
        raw = data.get("UserName")
        if isinstance(raw, str):
            key.user_name = raw
        raw = data.get("StartDate")
        if isinstance(raw, MSDate):
            key.start_date = raw
        raw = data.get("EndDate")
        if isinstance(raw, MSDate):
            key.end_date = raw
        raw = data.get("Signature")
        if isinstance(raw, str):
            key.signature = raw
        return key

    def to_json(self) -> dict:
        out = {}
        if self.user_name is not None:
            out["UserName"] = self.user_name
        out["StartDate"] = self.start_date
        out["EndDate"] = self.end_date
        if self.signature is not None:
            out["Signature"] = self.signature
        return out

    def save_to_string(self) -> str:
        return dumps(self.to_json())

    def save_to_bytes(self) -> bytes:
        return self.save_to_string().encode("utf-8")

    def clone(self) -> "StiTrialLicenseKey":
        return self.load_from_string(self.save_to_string())

    @staticmethod
    def load_from_string(json_text: str) -> "StiTrialLicenseKey":
        return StiTrialLicenseKey.from_json(loads(json_text))

    @staticmethod
    def parse(prefixed: str) -> "StiTrialLicenseKey | None":
        """StiTrialLicenseKey.Parse: null for whitespace, raises
        CryptographicError on malformed/tampered blobs."""
        if prefixed is None or not prefixed.strip():
            return None
        plaintext, _version = trial_deserialize(prefixed)
        return StiTrialLicenseKey.load_from_string(
            plaintext.decode("utf-8-sig"))

    def to_trial_string(self) -> str:
        return trial_serialize(self.save_to_bytes())

    def get_check_bytes(self) -> bytes:
        fresh = StiTrialLicenseKey()
        fresh.user_name = self.user_name
        fresh.start_date = self.start_date
        fresh.end_date = self.end_date
        return fresh.save_to_bytes()

    def get_signature_bytes(self) -> bytes:
        if not self.signature:
            # StiTrialLicenseKey.GetSignatureBytes returns null for a null
            # Signature, and any consumer (like the engine) dereferences it
            raise ValueError("Signature is null or empty")
        return from_base64_string(self.signature)

    def _now(self) -> datetime:
        from datetime import datetime as dt
        return dt.now(timezone.utc)

    @property
    def is_active(self) -> bool:
        now = self._now()
        return (bool(self.signature)
                and now >= self.start_date.to_datetime()
                and now < self.end_date.to_datetime())

    @property
    def is_expired(self) -> bool:
        return self._now() >= self.end_date.to_datetime()
