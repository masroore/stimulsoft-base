"""StiVersion, StiProductIdent / StiPlanIdent enums and the per-platform
availability extension sets, ported verbatim from Stimulsoft.Base 2026.3.2."""
from __future__ import annotations

from datetime import datetime, timezone

# StiVersion.Created: `new DateTime(2026, 8, 11)` -- the entitlement anchor
# for every IsValid* check (ExpirationDate > StiVersion.Created).
STI_VERSION_CREATED = datetime(2026, 8, 11, tzinfo=timezone.utc)

# StiProductIdent : long (StringEnumConverter). Serialization writes the
# defined name; unnamed values (e.g. 0) fall back to the raw number.
STI_PRODUCT_IDENT_NAMES = {
    1: "Ultimate", 2: "Net", 3: "Wpf", 4: "Web", 5: "Silverlight", 6: "Js",
    7: "Java", 8: "Php", 9: "NetCore", 10: "Uwp", 11: "Flex", 12: "BIDesigner",
    13: "DbsJs", 14: "DbsWin", 15: "DbsWeb", 16: "BIDesktop", 17: "BIServer",
    18: "BICloud", 20: "CloudReports", 21: "CloudDashboards", 22: "Angular",
    23: "DbsAngular", 24: "DbsPhp", 25: "FormsWin", 26: "FormsWeb",
    27: "FormsJs", 28: "FormsPhp", 29: "AppsWin", 30: "AppsWeb",
    31: "AppsJs", 32: "AppsPhp", 33: "CloudForms", 34: "CloudApps",
    35: "Avalonia", 36: "Python", 37: "DbsPython",
}
STI_PRODUCT_IDENT_VALUES = {name: v for v, name in STI_PRODUCT_IDENT_NAMES.items()}

# StiPlanIdent : int (StringEnumConverter), nullable on StiLicenseKey.
STI_PLAN_IDENT_NAMES = {
    100: "CloudTrial", 101: "CloudDeveloper", 102: "CloudSingle",
    103: "CloudTeam", 104: "CloudEnterprise",
    200: "ServerTrial", 201: "ServerTeam5", 202: "ServerTeam10",
    203: "ServerTeam25", 204: "ServerTeam50", 205: "ServerBusiness",
    206: "ServerEnterprise", 207: "ServerWorldWide",
    300: "BIServerSingle", 301: "BIServerTeam", 302: "BIServerSite",
    303: "BIServerWorldWide", 304: "BIServerEnterprise",
}
STI_PLAN_IDENT_VALUES = {name: v for v, name in STI_PLAN_IDENT_NAMES.items()}


def _idents(names: list[str]) -> frozenset[int]:
    return frozenset(STI_PRODUCT_IDENT_VALUES[n] for n in names)


# StiLicenseProductNetExt.IsNetFrameworkAvailable
NET_FRAMEWORK_IDENTS = _idents([
    "Ultimate", "Net", "Wpf", "Web", "Silverlight", "BIDesigner", "BIDesktop",
    "BIServer", "BICloud", "DbsWin", "DbsWeb", "CloudReports",
    "CloudDashboards", "CloudApps", "Angular", "DbsAngular", "AppsWin",
    "AppsWeb",
])
# StiLicenseProductWebExt.IsWebFrameworkAvailable
WEB_FRAMEWORK_IDENTS = _idents(["Ultimate", "Net", "Web"])
# StiLicenseProductReportsExt.IsReportsAvailable
REPORTS_IDENTS = _idents([
    "BIDesigner", "BIDesktop", "BIServer", "BICloud", "Ultimate", "Flex",
    "Java", "Js", "Net", "NetCore", "Php", "Python", "Silverlight", "Uwp",
    "Web", "Wpf", "Angular", "CloudReports",
])
# StiLicenseProductDashboardsExt.IsDashboardsAvailable
DASHBOARDS_IDENTS = _idents([
    "BIDesigner", "BIDesktop", "BIServer", "BICloud", "Ultimate", "DbsJs",
    "DbsWeb", "DbsWin", "DbsPhp", "DbsPython", "DbsAngular", "CloudDashboards",
])
# StiLicenseProductCloudExt.IsCloudAvailable
CLOUD_IDENTS = _idents([
    "BICloud", "CloudDashboards", "CloudReports", "CloudForms", "CloudApps",
])

ULTIMATE_IDENT = STI_PRODUCT_IDENT_VALUES["Ultimate"]
