"""sti_licensing: byte-faithful Python recreation of the Stimulsoft.Base
licensing system (Stimulsoft.Reports.Engine 2026.3.2 / net10.0), built for
analysis and differential testing against the assembly.

The .NET assembly is the source of truth; every module header cites the
decompiled type it mirrors. The package can parse, validate and re-serialize
license keys exactly like the engine, and -- via sti_licensing.diff --
compare its own verdicts against the real assembly running in a .NET host.
"""
from .blacklist import extract_blacklist_from_dll, blacklist_from_resource_text
from .crypto import (
    FULL_STIK,
    HELPER_STIK,
    TRIAL_PREFIX,
    TRIAL_STIK,
    CryptographicError,
    decrypt_from_string,
    encrypt_to_string,
    password_derive_bytes,
    sti_crypt_helper_decrypt,
    sti_crypt_helper_encrypt,
    trial_deserialize,
    trial_serialize,
)
from .id_protection import protect as id_protect
from .id_protection import unprotect as id_unprotect
from .jsonnet import MSDate, dumps, loads, parse_ms_date
from .license import StiLicenseError, sti_license
from .models import StiLicenseKey, StiLicenseProduct, StiTrialLicenseKey
from .products import STI_VERSION_CREATED
from .validators import (
    is_trial,
    is_valid,
    is_valid_license_key,
    is_valid_on_any_platform,
    is_valid_on_forms,
    is_valid_on_net_framework,
    is_valid_on_web_framework,
    is_valid_user_name,
    rsa_verify,
    trial_get_days_left,
    trial_get_phase,
    trial_is_valid,
    trial_is_valid_period,
    trial_is_valid_signature,
)

__version__ = "0.1.0"

__version__ = "0.1.0"


def __getattr__(name):
    # Lazy re-export so `python -m sti_licensing.creator` never triggers a
    # double import of the module.
    if name in ("Anchor", "Anchors", "mint_full_key", "mint_trial_key"):
        from . import creator
        return getattr(creator, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "MSDate", "STI_VERSION_CREATED", "CryptographicError", "StiLicenseError",
    "StiLicenseKey", "StiLicenseProduct", "StiTrialLicenseKey", "sti_license",
    "Anchor", "Anchors", "mint_full_key", "mint_trial_key",
    "FULL_STIK", "HELPER_STIK", "TRIAL_STIK", "TRIAL_PREFIX",
    "dumps", "loads", "parse_ms_date",
    "password_derive_bytes",
    "sti_crypt_helper_encrypt", "sti_crypt_helper_decrypt",
    "encrypt_to_string", "decrypt_from_string",
    "trial_serialize", "trial_deserialize",
    "extract_blacklist_from_dll", "blacklist_from_resource_text",
    "id_protect", "id_unprotect",
    "is_valid_license_key", "is_valid_user_name",
    "is_valid_on_net_framework", "is_valid_on_web_framework",
    "is_valid_on_any_platform", "is_valid_on_forms", "is_valid", "is_trial",
    "rsa_verify",
    "trial_is_valid", "trial_is_valid_period", "trial_is_valid_signature",
    "trial_get_phase", "trial_get_days_left",
]
