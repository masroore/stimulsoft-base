"""Json.NET-compatible serialization, as configured by StiJsonHelper.

Mirrors the exact writer configuration of Stimulsoft.Base's bundled
Newtonsoft fork for license objects:

    JsonSerializer.Create(StiJsonHelper.DefaultSerializerSettings)
    {
        Culture                = EN-invariant (useUserOverride: false),
        DefaultValueHandling   = Populate,          # write-side: nothing skipped
        DateFormatHandling     = MicrosoftDateFormat,
        NullValueHandling      = Ignore,
        ObjectCreationHandling = Auto,
    }
    JsonTextWriter { Formatting = Indented }   # 2 spaces
    StringWriter   { NewLine   = "\\r\\n" }

and the reader used by JsonConvert.PopulateObject (order-preserving,
`\\/` unescaping, Microsoft date strings).

Byte-level details verified against the assembly:
  - dates are written as /Date(unix_ms)/ with the two slashes escaped
    (`\\/Date(...)\\/`) only inside date-shaped strings;
  - control characters use the short escapes \\b \\f \\n \\r \\t and
    \\u00XX otherwise; non-ASCII is emitted raw (no \\u escaping);
  - enums with StringEnumConverter write their defined names, and raw
    numbers only for unnamed values.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

MS_DATE_RE = re.compile(r"^/Date\((-?\d+)([+-]\d{4})?\)/$")
DOTNET_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# DateTime default in .NET: 0001-01-01T00:00:00Z -> /Date(-62135596800000)/
DOTNET_EPOCH_MS = -62135596800000


@dataclass(frozen=True)
class MSDate:
    """A Json.NET Microsoft-format date instant.

    `ms` is milliseconds since the Unix epoch (UTC). `local` mirrors the
    DateTime Kind semantics: a value parsed with a +HHMM suffix has
    Kind=Local, and Json.NET re-emits it with the WRITER machine's local
    UTC offset at that instant (differentially confirmed); UTC/Unspecified
    values are written without an offset.
    """
    ms: int
    local: bool = False

    def to_datetime(self) -> datetime:
        return UNIX_EPOCH + timedelta(milliseconds=self.ms)

    @staticmethod
    def from_datetime(dt: datetime, local: bool = False) -> "MSDate":
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ms = int((dt - UNIX_EPOCH) / timedelta(milliseconds=1))
        return MSDate(ms, local)

    @staticmethod
    def dotnet_default() -> "MSDate":
        return MSDate(DOTNET_EPOCH_MS)


def _local_offset_minutes(ms: int) -> int:
    """The local timezone's UTC offset at the given instant, the way
    Json.NET appends it for Kind=Local dates."""
    local = datetime.fromtimestamp(ms / 1000).astimezone()
    offset = local.utcoffset()
    return int(offset.total_seconds() // 60)


def parse_ms_date(value) -> MSDate | None:
    if not isinstance(value, str):
        return None
    m = MS_DATE_RE.match(value)
    if not m:
        return None
    return MSDate(int(m.group(1)), local=m.group(2) is not None)


def ms_date_to_string(d: MSDate) -> str:
    text = f"/Date({d.ms}"
    if d.local:
        offset_minutes = _local_offset_minutes(d.ms)
        sign = "-" if offset_minutes < 0 else "+"
        minutes = abs(offset_minutes)
        text += f"{sign}{minutes // 60:02d}{minutes % 60:02d}"
    return text + ")/"


_SHORT_ESCAPES = {
    0x08: "\\b", 0x09: "\\t", 0x0A: "\\n",
    0x0C: "\\f", 0x0D: "\\r",
}


def _escape_string(value: str) -> str:
    out = []
    for ch in value:
        code = ord(ch)
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif code in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[code])
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _escape_jsonnet_string(value: str) -> str:
    escaped = _escape_string(value)
    # Json.NET backslash-escapes '/' only inside Microsoft date tokens
    if MS_DATE_RE.match(value):
        escaped = escaped.replace("/", "\\/")
    return escaped


def _is_ms_date(value) -> bool:
    return isinstance(value, MSDate)


def _emit(value, indent: int, out: list) -> None:
    pad = "  " * indent
    if isinstance(value, dict):
        if not value:
            out.append("{}")
            return
        out.append("{")
        items = list(value.items())
        for idx, (k, v) in enumerate(items):
            out.append(f"\r\n{pad}  {_escape_string(k)}: ")
            _emit(v, indent + 1, out)
            if idx < len(items) - 1:
                out.append(",")
        out.append(f"\r\n{pad}}}")
    elif isinstance(value, (list, tuple)):
        if not value:
            out.append("[]")
            return
        out.append("[")
        for idx, item in enumerate(value):
            out.append(f"\r\n{pad}  ")
            _emit(item, indent + 1, out)
            if idx < len(value) - 1:
                out.append(",")
        out.append(f"\r\n{pad}]")
    elif isinstance(value, str):
        out.append(_escape_jsonnet_string(value))
    elif _is_ms_date(value):
        out.append(_escape_jsonnet_string(ms_date_to_string(value)))
    elif isinstance(value, bool):
        out.append("true" if value else "false")
    elif value is None:
        out.append("null")
    elif isinstance(value, int):
        out.append(repr(value))
    elif isinstance(value, float):
        out.append(repr(value))  # corpus avoids floats; EN culture parity
    else:
        raise TypeError(f"unsupported type: {type(value)}")


def dumps(obj) -> str:
    """Serialize to the exact byte layout of StiLicenseObject.SaveToString."""
    out: list = []
    _emit(obj, 0, out)
    return "".join(out)


def loads(text: str) -> dict:
    """Parse like JsonConvert.PopulateObject into an order-preserving dict,
    with Microsoft date strings converted to MSDate values."""
    plain = text.replace("\\/Date(", "/Date(").replace(")\\/", ")/")
    obj = json.loads(plain, object_pairs_hook=dict)
    return _convert_dates(obj)


def _convert_dates(value):
    if isinstance(value, dict):
        return {k: _convert_dates(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_convert_dates(v) for v in value]
    parsed = parse_ms_date(value)
    return parsed if parsed is not None else value
