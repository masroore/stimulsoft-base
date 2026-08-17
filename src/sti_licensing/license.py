"""StiLicense / StiTrialLicense static state machines, ported from
Stimulsoft.Base 2026.3.2 (SetNewLicenseKey / SetKey flows)."""
from __future__ import annotations

from . import validators
from .crypto import TRIAL_PREFIX
from .models import StiLicenseKey, StiTrialLicenseKey

TRIAL_PREFIX_ = TRIAL_PREFIX


class StiLicenseError(Exception):
    """The two exceptions SetNewLicenseKey/SetKey throw with throwException:
    'The license key is invalid...' (blacklisted/empty user name) and
    'The license key is not valid!' / 'The trial license key is not valid!'."""


class _StiLicenseState:
    """Module-level singleton mirroring the static fields of StiLicense
    (key, licenseKey) and StiTrialLicense (key, licenseKey)."""

    def __init__(self) -> None:
        self.key: str | None = None
        self.license_key: StiLicenseKey | None = None
        self.trial_key: str | None = None
        self.trial_license_key: StiTrialLicenseKey | None = None
        self.blacklist: set[str] | None = None

    # -- StiLicense --------------------------------------------------------
    def set_new_license_key(self, value: str | None,
                            throw_exception: bool = True) -> None:
        if value is None or not value.strip():
            self.key = None
            self.license_key = None
            self.trial_key = None
            self.trial_license_key = None
            return
        if value.startswith(TRIAL_PREFIX_):
            self._set_trial_key(value, throw_exception)
            return
        license_key: StiLicenseKey | None = None
        try:
            license_key = StiLicenseKey.get(value)
        except Exception:
            if throw_exception:
                raise
        if license_key is not None and not validators.is_valid_user_name(
                license_key.user_name, self.blacklist):
            self.key = None
            self.license_key = None
            if throw_exception:
                raise StiLicenseError(
                    "The license key is invalid. In order to use Stimulsoft "
                    "products, please obtain and install a new valid license "
                    "key.")
        elif validators.is_valid_license_key(license_key):
            self.license_key = license_key
            self.key = value
        else:
            if throw_exception:
                raise StiLicenseError("The license key is not valid!")
            self.key = None
            self.license_key = None

    # -- StiTrialLicense ---------------------------------------------------
    def _set_trial_key(self, value: str, throw_exception: bool) -> None:
        trial_key: StiTrialLicenseKey | None = None
        try:
            trial_key = StiTrialLicenseKey.parse(value)
        except Exception:
            if throw_exception:
                raise
        if trial_key is None or not validators.trial_is_valid(trial_key):
            self.trial_key = None
            self.trial_license_key = None
            if throw_exception:
                raise StiLicenseError("The trial license key is not valid!")
        else:
            self.trial_license_key = trial_key
            self.trial_key = value


# Singleton, importable as `from sti_licensing.license import sti_license`.
sti_license = _StiLicenseState()
