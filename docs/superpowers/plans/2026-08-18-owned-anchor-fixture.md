# Owned Anchor Fixture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a clean-room .NET 10 RSA verifier fixture and a guarded Python updater that replaces only the fixture's embedded full and trial sentinel moduli with public keys produced by `sti_licensing.creator`.

**Architecture:** A repository-owned fixture executable embeds deterministic, fixed-width Base64 modulus strings in managed metadata and verifies raw payload signatures for two profiles. A Python library validates the fixture marker and sentinel counts, validates existing public PEM files, performs equal-length UTF-16LE replacement atomically, and exposes a thin CLI. Standard-library unit and integration tests prove the original fixture rejects local signatures and the updated copy accepts them without implementing or modifying Stimulsoft licensing behavior.

**Tech Stack:** .NET 10/C#, Python 3.10+, `cryptography>=41`, `unittest`, RSA PKCS#1 v1.5 with SHA-256.

## Global Constraints

- The target is a purpose-built assembly owned by this repository; never copy decompiled Stimulsoft code or modify `Stimulsoft.Base.dll`.
- Support only `full` RSA-4096/SHA-256 and `trial` RSA-2048/SHA-256 profiles with exponent 65537.
- Read only `full_public.pem` and `trial_public.pem`; the updater never reads, creates, or overwrites private key material.
- Require the unique fixture marker and both exact sentinel values; expose no arbitrary search, replacement, offset, or validation-bypass options.
- Never patch in place; require a distinct output path and explicit `--overwrite` authorization for an existing output.
- Use Python's standard-library `unittest`; add no dependency beyond the existing `cryptography>=41` requirement.
- Keep the fixture independent of all Stimulsoft NuGet packages and license container types.

---

## File Structure

- `src/sti_anchor_fixture/StiAnchorFixture.csproj`: package-free .NET 10 executable project.
- `src/sti_anchor_fixture/FixtureAnchors.cs`: owned marker, deterministic sentinel modulus literals, and profile lookup.
- `src/sti_anchor_fixture/SignatureVerifier.cs`: RSA import and PKCS#1 v1.5/SHA-256 verification.
- `src/sti_anchor_fixture/Program.cs`: strict `verify PROFILE DATA_B64 SIGNATURE_B64` CLI.
- `src/sti_licensing/fixture_patcher.py`: fixture recognition, public PEM validation, exact replacement, atomic output, and fingerprints.
- `tools/licensing/patch_anchor_fixture.py`: thin command-line adapter over `fixture_patcher.main()`.
- `tests/test_fixture_patcher.py`: pure Python unit tests for guards, key validation, replacement, output, and reporting.
- `tests/test_anchor_fixture_integration.py`: build/sign/run tests across original and updated fixture copies.
- `src/sti_licensing/README.md`: fixture build, patch, and verification commands plus explicit safety boundary.

---

### Task 1: Build the Clean-Room .NET Verifier Fixture

**Files:**
- Create: `src/sti_anchor_fixture/StiAnchorFixture.csproj`
- Create: `src/sti_anchor_fixture/FixtureAnchors.cs`
- Create: `src/sti_anchor_fixture/SignatureVerifier.cs`
- Create: `src/sti_anchor_fixture/Program.cs`

**Interfaces:**
- Consumes: Base64 payload and signature strings supplied on the command line.
- Produces: `FixtureAnchors.Marker`, `FixtureAnchors.GetModulus(string profile)`, `SignatureVerifier.Verify(string profile, byte[] data, byte[] signature)`, and process exit codes 0 valid, 1 invalid, 2 input error.

- [ ] **Step 1: Create the package-free .NET 10 project**

Create `src/sti_anchor_fixture/StiAnchorFixture.csproj`:

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <AssemblyName>StiAnchorFixture</AssemblyName>
    <RootNamespace>StiAnchorFixture</RootNamespace>
  </PropertyGroup>
</Project>
```

- [ ] **Step 2: Define the owned marker and deterministic sentinel contract**

In `FixtureAnchors.cs`, define:

```csharp
namespace StiAnchorFixture;

internal static class FixtureAnchors
{
    internal const string Marker =
        "STI-ANCHOR-FIXTURE:v1:OWNED-BY-THIS-REPOSITORY";

    // Full byte i is (i * 73 + 41) & 0xff; trial byte i is
    // (i * 151 + 83) & 0xff. Byte 0 has bit 7 set and the final byte
    // has bit 0 set. The Python updater derives the same values.
    internal const string FullSentinel =
        "qXK7BE2W3yhxugNMld4ncLkCS5TdJm+4AUqT3CVutwBJktskbbb/SJHaI2y1/keQ2SJrtP1Gj9gharP8RY7XIGmy+0SN1h9osfpDjNUeZ7D5QovUHWav+EGK0xxlrvdAidIbZK32P4jRGmOs9T6H0Bliq/Q9hs8YYarzPIXOF2Cp8juEzRZfqPE6g8wVXqfwOYLLFF2m7ziByhNcpe43gMkSW6TtNn/IEVqj7DV+xxBZous0fcYPWKHqM3zFDleg6TJ7xA1Wn+gxesMMVZ7nMHnCC1Sd5i94wQpTnOUud8AJUpvkLXa/CFGa4yx1vgdQmeIrdL0GT5jhKnO8BU6X4ClyuwRNlt8ocboDTJXeJ3C5AkuU3SZvuAFKk9wlbrcASZLbJG22/0iR2iNstf5HkNkia7T9Ro/YIWqz/EWO1yBpsvtEjdYfaLH6Q4zVHmew+UKL1B1mr/hBitMcZa73QInSG2St9j+I0RpjrPU+h9AZYqv0PYbPGGGq8zyFzhdgqfI7hM0WX6jxOoPMFV6n8DmCyxRdpu84gcoTXKXuN4DJEluk7TZ/yBFao+w1fscQWaLrNH3GD1ih6jN8xQ5XoOkye8QNVp/oMXrDDFWe5zB5wgtUneYveMEKU5zlLnfACVKb5C12vwhRmuMsdb4HUJniK3S9Bk+Y4SpzvAVOl+E=";
    internal const string TrialSentinel =
        "0+qBGK9G3XQLojnQZ/6VLMNa8Ygftk3kexKpQNduBZwzymH4jya9VOuCGbBH3nUMozrRaP+WLcRb8okgt07lfBOqQdhvBp00y2L5kCe+VeyDGrFI33YNpDvSaQCXLsVc84ohuE/mfRSrQtlwB541zGP6kSi/Vu2EG7JJ4HcOpTzTagGYL8Zd9IsiuVDnfhWsQ9pxCJ82zWT7kinAV+6FHLNK4XgPpj3UawKZMMde9YwjulHofxatRNtyCaA3zmX8kyrBWO+GHbRL4nkQpz7VbAOaMchf9o0ku1LpgBeuRdxzCqE4z2b9lCvCWfCHHrVM43oRqD/WbQSbMslg944lvQ==";

    internal static string GetModulus(string profile) => profile switch
    {
        "full" => FullSentinel,
        "trial" => TrialSentinel,
        _ => throw new ArgumentException("profile must be 'full' or 'trial'"),
    };
}
```

The literals above are deterministic, are 684 and 344 Base64 characters,
and decode to exactly 512 and 256 bytes. Because they are `const string`
values, the compiler emits each literal once in the managed `#US` heap as
UTF-16LE.

- [ ] **Step 3: Implement profile-specific signature verification**

Create `SignatureVerifier.cs`:

```csharp
using System.Security.Cryptography;

namespace StiAnchorFixture;

internal static class SignatureVerifier
{
    internal static bool Verify(string profile, byte[] data, byte[] signature)
    {
        byte[] modulus = Convert.FromBase64String(FixtureAnchors.GetModulus(profile));
        int expectedLength = profile == "full" ? 512 : 256;
        if (signature.Length != expectedLength)
            return false;

        using RSA rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = modulus,
            Exponent = [1, 0, 1],
        });
        return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
    }
}
```

- [ ] **Step 4: Implement a strict fixture CLI**

Create `Program.cs` with no Stimulsoft types or package references:

```csharp
using StiAnchorFixture;

if (args.Length == 1 && args[0] == "identify")
{
    Console.WriteLine(FixtureAnchors.Marker);
    return 0;
}

if (args.Length != 4 || args[0] != "verify")
{
    Console.Error.WriteLine(
        "usage: StiAnchorFixture verify <full|trial> <data-base64> <signature-base64>");
    return 2;
}

try
{
    byte[] data = Convert.FromBase64String(args[2]);
    byte[] signature = Convert.FromBase64String(args[3]);
    bool valid = SignatureVerifier.Verify(args[1], data, signature);
    Console.WriteLine(valid ? "VALID" : "INVALID");
    return valid ? 0 : 1;
}
catch (Exception ex) when (ex is ArgumentException or FormatException
                           or System.Security.Cryptography.CryptographicException)
{
    Console.Error.WriteLine(ex.Message);
    return 2;
}
```

- [ ] **Step 5: Build and inspect the fixture metadata contract**

Run:

```bash
dotnet build src/sti_anchor_fixture/StiAnchorFixture.csproj
python3 - <<'PY'
from pathlib import Path

marker = "STI-ANCHOR-FIXTURE:v1:OWNED-BY-THIS-REPOSITORY"
full = "qXK7BE2W3yhxugNMld4ncLkCS5TdJm+4AUqT3CVutwBJktskbbb/SJHaI2y1/keQ2SJrtP1Gj9gharP8RY7XIGmy+0SN1h9osfpDjNUeZ7D5QovUHWav+EGK0xxlrvdAidIbZK32P4jRGmOs9T6H0Bliq/Q9hs8YYarzPIXOF2Cp8juEzRZfqPE6g8wVXqfwOYLLFF2m7ziByhNcpe43gMkSW6TtNn/IEVqj7DV+xxBZous0fcYPWKHqM3zFDleg6TJ7xA1Wn+gxesMMVZ7nMHnCC1Sd5i94wQpTnOUud8AJUpvkLXa/CFGa4yx1vgdQmeIrdL0GT5jhKnO8BU6X4ClyuwRNlt8ocboDTJXeJ3C5AkuU3SZvuAFKk9wlbrcASZLbJG22/0iR2iNstf5HkNkia7T9Ro/YIWqz/EWO1yBpsvtEjdYfaLH6Q4zVHmew+UKL1B1mr/hBitMcZa73QInSG2St9j+I0RpjrPU+h9AZYqv0PYbPGGGq8zyFzhdgqfI7hM0WX6jxOoPMFV6n8DmCyxRdpu84gcoTXKXuN4DJEluk7TZ/yBFao+w1fscQWaLrNH3GD1ih6jN8xQ5XoOkye8QNVp/oMXrDDFWe5zB5wgtUneYveMEKU5zlLnfACVKb5C12vwhRmuMsdb4HUJniK3S9Bk+Y4SpzvAVOl+E="
trial = "0+qBGK9G3XQLojnQZ/6VLMNa8Ygftk3kexKpQNduBZwzymH4jya9VOuCGbBH3nUMozrRaP+WLcRb8okgt07lfBOqQdhvBp00y2L5kCe+VeyDGrFI33YNpDvSaQCXLsVc84ohuE/mfRSrQtlwB541zGP6kSi/Vu2EG7JJ4HcOpTzTagGYL8Zd9IsiuVDnfhWsQ9pxCJ82zWT7kinAV+6FHLNK4XgPpj3UawKZMMde9YwjulHofxatRNtyCaA3zmX8kyrBWO+GHbRL4nkQpz7VbAOaMchf9o0ku1LpgBeuRdxzCqE4z2b9lCvCWfCHHrVM43oRqD/WbQSbMslg944lvQ=="
path = Path("src/sti_anchor_fixture/bin/Debug/net10.0/StiAnchorFixture.dll")
data = path.read_bytes()
for label, value in (("fixture marker", marker), ("full sentinel", full),
                     ("trial sentinel", trial)):
    count = data.count(value.encode("utf-16le"))
    assert count == 1, f"{label}: expected once, found {count}"
print(path)
PY
dotnet src/sti_anchor_fixture/bin/Debug/net10.0/StiAnchorFixture.dll identify
```

Expected output ends with:

```text
src/sti_anchor_fixture/bin/Debug/net10.0/StiAnchorFixture.dll
STI-ANCHOR-FIXTURE:v1:OWNED-BY-THIS-REPOSITORY
```

- [ ] **Step 6: Commit the fixture**

```bash
git add src/sti_anchor_fixture
git commit -m "Add owned RSA anchor fixture"
```

---

### Task 2: Implement Guarded Fixture Patching with Unit Tests

**Files:**
- Create: `src/sti_licensing/fixture_patcher.py`
- Create: `tests/__init__.py`
- Create: `tests/test_fixture_patcher.py`

**Interfaces:**
- Consumes: Fixture bytes, `full_public.pem`, `trial_public.pem`, distinct input/output paths, and an overwrite flag.
- Produces: `ProfileSpec`, `PatchReport`, `FixturePatchError`, `patch_fixture_bytes()`, `load_public_modulus()`, and `patch_fixture()`.

- [ ] **Step 1: Write tests for deterministic sentinels and fixture recognition**

Create `tests/__init__.py` as an empty package marker. In `tests/test_fixture_patcher.py`, start with:

```python
from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from sti_licensing.fixture_patcher import (
    FIXTURE_MARKER,
    PROFILES,
    FixturePatchError,
    patch_fixture_bytes,
)


def fixture_bytes() -> bytes:
    parts = [FIXTURE_MARKER.encode("utf-16le")]
    parts.extend(spec.sentinel_b64.encode("utf-16le")
                 for spec in PROFILES.values())
    return b"fixture-prefix" + b"|".join(parts) + b"fixture-suffix"


class FixtureBytesTests(unittest.TestCase):
    def test_sentinel_lengths_match_profile_widths(self):
        self.assertEqual(512, len(base64.b64decode(PROFILES["full"].sentinel_b64)))
        self.assertEqual(256, len(base64.b64decode(PROFILES["trial"].sentinel_b64)))

    def test_replaces_each_sentinel_once_and_preserves_size(self):
        original = fixture_bytes()
        replacements = {
            name: bytes([index + 1]) * (spec.bits // 8)
            for index, (name, spec) in enumerate(PROFILES.items())
        }
        patched = patch_fixture_bytes(original, replacements)
        self.assertEqual(len(original), len(patched))
        for name, spec in PROFILES.items():
            replacement = base64.b64encode(replacements[name]).decode("ascii")
            self.assertNotIn(spec.sentinel_b64.encode("utf-16le"), patched)
            self.assertEqual(1, patched.count(replacement.encode("utf-16le")))

    def test_rejects_missing_marker(self):
        with self.assertRaisesRegex(FixturePatchError, "fixture marker"):
            patch_fixture_bytes(b"not the owned fixture", {
                name: bytes(spec.bits // 8) for name, spec in PROFILES.items()
            })

    def test_rejects_duplicate_marker(self):
        data = fixture_bytes() + FIXTURE_MARKER.encode("utf-16le")
        with self.assertRaisesRegex(FixturePatchError, "exactly once"):
            patch_fixture_bytes(data, {
                name: bytes(spec.bits // 8) for name, spec in PROFILES.items()
            })

    def test_rejects_missing_or_duplicate_sentinel(self):
        replacements = {
            name: bytes(spec.bits // 8) for name, spec in PROFILES.items()
        }
        missing = fixture_bytes().replace(
            PROFILES["full"].sentinel_b64.encode("utf-16le"), b"", 1)
        with self.assertRaisesRegex(FixturePatchError, "full sentinel"):
            patch_fixture_bytes(missing, replacements)
        duplicate = fixture_bytes() + PROFILES["trial"].sentinel_b64.encode("utf-16le")
        with self.assertRaisesRegex(FixturePatchError, "trial sentinel"):
            patch_fixture_bytes(duplicate, replacements)
```

- [ ] **Step 2: Run the byte-patching tests and verify they fail**

Run:

```bash
PYTHONPATH=src python3 -m unittest tests.test_fixture_patcher.FixtureBytesTests -v
```

Expected: import failure because `sti_licensing.fixture_patcher` does not exist.

- [ ] **Step 3: Implement deterministic profile specifications and byte replacement**

Create the beginning of `src/sti_licensing/fixture_patcher.py`:

```python
from __future__ import annotations

import base64
import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

FIXTURE_MARKER = "STI-ANCHOR-FIXTURE:v1:OWNED-BY-THIS-REPOSITORY"


class FixturePatchError(ValueError):
    pass


@dataclass(frozen=True)
class ProfileSpec:
    name: str
    bits: int
    pem_name: str
    sentinel_b64: str


@dataclass(frozen=True)
class PatchReport:
    input_sha256: str
    output_sha256: str
    key_sha256: dict[str, str]


def _sentinel_b64(size: int, multiplier: int, increment: int) -> str:
    value = bytearray((i * multiplier + increment) & 0xff
                      for i in range(size))
    value[0] |= 0x80
    value[-1] |= 1
    return base64.b64encode(value).decode("ascii")


PROFILES = {
    "full": ProfileSpec(
        "full", 4096, "full_public.pem", _sentinel_b64(512, 73, 41)),
    "trial": ProfileSpec(
        "trial", 2048, "trial_public.pem", _sentinel_b64(256, 151, 83)),
}


def _require_once(data: bytes, value: bytes, label: str) -> None:
    count = data.count(value)
    if count != 1:
        raise FixturePatchError(f"{label} must occur exactly once; found {count}")


def patch_fixture_bytes(data: bytes, replacements: dict[str, bytes]) -> bytes:
    marker = FIXTURE_MARKER.encode("utf-16le")
    _require_once(data, marker, "fixture marker")
    patched = data
    for name, spec in PROFILES.items():
        sentinel = spec.sentinel_b64.encode("utf-16le")
        _require_once(data, sentinel, f"{name} sentinel")
        try:
            modulus = replacements[name]
        except KeyError as exc:
            raise FixturePatchError(f"missing {name} replacement") from exc
        if len(modulus) != spec.bits // 8:
            raise FixturePatchError(
                f"{name} modulus must be {spec.bits // 8} bytes")
        replacement = base64.b64encode(modulus).decode("ascii").encode("utf-16le")
        if len(replacement) != len(sentinel):
            raise FixturePatchError(f"{name} replacement length mismatch")
        patched = patched.replace(sentinel, replacement, 1)
    return patched
```

- [ ] **Step 4: Run the byte-patching tests**

Run:

```bash
PYTHONPATH=src python3 -m unittest tests.test_fixture_patcher.FixtureBytesTests -v
```

Expected: all `FixtureBytesTests` pass.

- [ ] **Step 5: Add public PEM validation tests**

Extend `tests/test_fixture_patcher.py` with imports for `serialization` and `load_public_modulus`, a helper that writes public PEM only, and tests for correct size, wrong size, wrong exponent, malformed PEM, and a private PEM passed under a public filename:

```python
from cryptography.hazmat.primitives import serialization
from sti_licensing.fixture_patcher import load_public_modulus


def write_public_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))


class PublicKeyTests(unittest.TestCase):
    def test_loads_expected_public_modulus(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path = Path(tmp) / "trial_public.pem"
            write_public_key(path, key)
            modulus = load_public_modulus(path, PROFILES["trial"])
            expected = key.public_key().public_numbers().n.to_bytes(256, "big")
            self.assertEqual(expected, modulus)

    def test_rejects_wrong_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path = Path(tmp) / "full_public.pem"
            write_public_key(path, key)
            with self.assertRaisesRegex(FixturePatchError, "4096-bit"):
                load_public_modulus(path, PROFILES["full"])

    def test_rejects_wrong_exponent(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = rsa.generate_private_key(public_exponent=3, key_size=2048)
            path = Path(tmp) / "trial_public.pem"
            write_public_key(path, key)
            with self.assertRaisesRegex(FixturePatchError, "exponent 65537"):
                load_public_modulus(path, PROFILES["trial"])

    def test_rejects_malformed_or_private_pem(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trial_public.pem"
            path.write_bytes(b"not a PEM")
            with self.assertRaisesRegex(FixturePatchError, "cannot load"):
                load_public_modulus(path, PROFILES["trial"])
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()))
            with self.assertRaisesRegex(FixturePatchError, "public RSA key"):
                load_public_modulus(path, PROFILES["trial"])
```

- [ ] **Step 6: Implement public-only PEM loading**

Append to `fixture_patcher.py`:

```python
def load_public_modulus(path: Path, spec: ProfileSpec) -> bytes:
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise FixturePatchError(f"cannot load public key {path}: {exc}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise FixturePatchError(f"{path} is not a public RSA key")
    numbers = key.public_numbers()
    if key.key_size != spec.bits:
        raise FixturePatchError(f"{path} must contain a {spec.bits}-bit RSA key")
    if numbers.e != 65537:
        raise FixturePatchError(f"{path} must use exponent 65537")
    return numbers.n.to_bytes(spec.bits // 8, "big")
```

Run:

```bash
PYTHONPATH=src python3 -m unittest tests.test_fixture_patcher.PublicKeyTests -v
```

Expected: all `PublicKeyTests` pass.

- [ ] **Step 7: Add filesystem and atomic-output tests**

Add tests that create public keys, call `patch_fixture()`, and assert: input remains unchanged; output is distinct and updated; input/output collision fails; existing output fails without overwrite; overwrite succeeds; all fingerprints are 64 lowercase hex characters. Mock the post-write validator to raise and assert no final output or temporary sibling remains.

Use this public interface in the tests:

```python
report = patch_fixture(input_path, output_path, anchors_dir, overwrite=False)
self.assertRegex(report.input_sha256, r"^[0-9a-f]{64}$")
self.assertRegex(report.output_sha256, r"^[0-9a-f]{64}$")
self.assertEqual({"full", "trial"}, set(report.key_sha256))
```

- [ ] **Step 8: Implement guarded atomic output and post-write validation**

Append these functions to `fixture_patcher.py`:

```python
def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_patched(data: bytes, replacements: dict[str, bytes]) -> None:
    _require_once(data, FIXTURE_MARKER.encode("utf-16le"), "fixture marker")
    for name, spec in PROFILES.items():
        if data.count(spec.sentinel_b64.encode("utf-16le")) != 0:
            raise FixturePatchError(f"{name} sentinel remains after update")
        replacement = base64.b64encode(replacements[name]).decode("ascii").encode("utf-16le")
        _require_once(data, replacement, f"{name} replacement")


def patch_fixture(input_path: Path, output_path: Path, anchors_dir: Path,
                  *, overwrite: bool = False) -> PatchReport:
    source = input_path.resolve()
    destination = output_path.resolve()
    if source == destination:
        raise FixturePatchError("input and output paths must be different")
    if destination.exists() and not overwrite:
        raise FixturePatchError(f"output already exists: {output_path}")

    original = source.read_bytes()
    replacements = {
        name: load_public_modulus(anchors_dir / spec.pem_name, spec)
        for name, spec in PROFILES.items()
    }
    patched = patch_fixture_bytes(original, replacements)
    destination.parent.mkdir(parents=True, exist_ok=True)

    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
                dir=destination.parent, prefix=f".{destination.name}.",
                suffix=".tmp", delete=False) as handle:
            temp_path = Path(handle.name)
            handle.write(patched)
            handle.flush()
            os.fsync(handle.fileno())
        written = temp_path.read_bytes()
        if written != patched:
            raise FixturePatchError("short or changed fixture write")
        _validate_patched(written, replacements)
        os.replace(temp_path, destination)
        temp_path = None
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    final = destination.read_bytes()
    _validate_patched(final, replacements)
    return PatchReport(
        input_sha256=_sha256(original),
        output_sha256=_sha256(final),
        key_sha256={name: _sha256(value)
                    for name, value in replacements.items()},
    )
```

- [ ] **Step 9: Run all patcher unit tests and inspect formatting**

Run:

```bash
PYTHONPATH=src python3 -m unittest tests.test_fixture_patcher -v
python3 -m compileall -q src/sti_licensing/fixture_patcher.py tests/test_fixture_patcher.py
git diff --check
```

Expected: all tests pass and both checks produce no errors.

- [ ] **Step 10: Commit the patching library and unit tests**

```bash
git add src/sti_licensing/fixture_patcher.py tests/__init__.py tests/test_fixture_patcher.py
git commit -m "Add guarded fixture anchor patcher"
```

---

### Task 3: Add the Patcher CLI and Failure Reporting

**Files:**
- Modify: `src/sti_licensing/fixture_patcher.py`
- Create: `tools/licensing/patch_anchor_fixture.py`
- Modify: `tests/test_fixture_patcher.py`

**Interfaces:**
- Consumes: `--input`, `--output`, `--anchors`, and optional `--overwrite`.
- Produces: exit 0 plus assembly/key SHA-256 lines on success; argparse exit 2 or fixture error exit 1 with no traceback on expected failures.

- [ ] **Step 1: Write CLI parser and reporting tests**

Add `CliTests` using `contextlib.redirect_stdout`, `redirect_stderr`, and temporary fixture/key files. Exercise `main([...])` directly:

```python
rc = main([
    "--input", str(input_path),
    "--output", str(output_path),
    "--anchors", str(anchors_dir),
])
self.assertEqual(0, rc)
self.assertIn("input sha256:", stdout.getvalue())
self.assertIn("output sha256:", stdout.getvalue())
self.assertIn("full key sha256:", stdout.getvalue())
self.assertIn("trial key sha256:", stdout.getvalue())
```

Also assert an unrecognized binary returns 1, prints a focused `error:` line to stderr, creates no output, and emits no traceback.

- [ ] **Step 2: Run CLI tests and verify they fail**

Run:

```bash
PYTHONPATH=src python3 -m unittest tests.test_fixture_patcher.CliTests -v
```

Expected: import or attribute failure because `main` is not implemented.

- [ ] **Step 3: Implement the CLI in the library module**

Add `argparse` and `sys` imports, then append:

```python
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Replace public anchors in the owned StiAnchorFixture DLL")
    parser.add_argument("--input", type=Path, required=True,
                        help="unmodified StiAnchorFixture.dll")
    parser.add_argument("--output", type=Path, required=True,
                        help="path for the updated fixture copy")
    parser.add_argument("--anchors", type=Path, required=True,
                        help="directory containing full_public.pem and trial_public.pem")
    parser.add_argument("--overwrite", action="store_true",
                        help="replace an existing output after all validation succeeds")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = patch_fixture(args.input, args.output, args.anchors,
                               overwrite=args.overwrite)
    except (FixturePatchError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"input sha256: {report.input_sha256}")
    print(f"output sha256: {report.output_sha256}")
    for name in ("full", "trial"):
        print(f"{name} key sha256: {report.key_sha256[name]}")
    return 0
```

- [ ] **Step 4: Add the thin executable wrapper**

Create `tools/licensing/patch_anchor_fixture.py`:

```python
#!/usr/bin/env python3
"""Update the public anchors in the repository-owned StiAnchorFixture DLL."""
from sti_licensing.fixture_patcher import main


if __name__ == "__main__":
    raise SystemExit(main())
```

- [ ] **Step 5: Run CLI tests and inspect help output**

Run:

```bash
PYTHONPATH=src python3 -m unittest tests.test_fixture_patcher.CliTests -v
PYTHONPATH=src python3 tools/licensing/patch_anchor_fixture.py --help
```

Expected: tests pass; help lists exactly `--input`, `--output`, `--anchors`, and `--overwrite`, with no arbitrary replacement controls.

- [ ] **Step 6: Commit the CLI**

```bash
git add src/sti_licensing/fixture_patcher.py tools/licensing/patch_anchor_fixture.py tests/test_fixture_patcher.py
git commit -m "Add owned fixture patcher CLI"
```

---

### Task 4: Prove End-to-End Rejection and Acceptance

**Files:**
- Create: `tests/test_anchor_fixture_integration.py`

**Interfaces:**
- Consumes: `Anchor.generate()`/`Anchor.save()`, the built fixture DLL, and `patch_fixture()`.
- Produces: automated proof for original rejection, updated acceptance, payload tamper rejection, and cross-profile rejection for both profiles.

- [ ] **Step 1: Write the integration test harness**

Create `tests/test_anchor_fixture_integration.py` with a class-level build and per-test temporary anchors:

```python
from __future__ import annotations

import base64
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from sti_licensing.creator import Anchor
from sti_licensing.fixture_patcher import patch_fixture

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "src/sti_anchor_fixture/StiAnchorFixture.csproj"
FIXTURE = ROOT / "src/sti_anchor_fixture/bin/Debug/net10.0/StiAnchorFixture.dll"
PAYLOAD = b"owned-anchor-fixture:v1:deterministic-payload"


class AnchorFixtureIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("dotnet") is None:
            raise unittest.SkipTest("dotnet SDK is not installed")
        subprocess.run(["dotnet", "build", str(PROJECT)], cwd=ROOT,
                       check=True, capture_output=True, text=True)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.anchors = self.directory / "anchors"
        self.full = Anchor.generate("full", 4096)
        self.trial = Anchor.generate("trial", 2048)
        self.full.save(self.anchors)
        self.trial.save(self.anchors)
        self.updated = self.directory / "StiAnchorFixture.updated.dll"
        patch_fixture(FIXTURE, self.updated, self.anchors)

    def run_fixture(self, dll: Path, profile: str, payload: bytes,
                    signature: bytes) -> subprocess.CompletedProcess[str]:
        return subprocess.run([
            "dotnet", str(dll), "verify", profile,
            base64.b64encode(payload).decode("ascii"),
            base64.b64encode(signature).decode("ascii"),
        ], cwd=ROOT, capture_output=True, text=True)
```

- [ ] **Step 2: Add original rejection and updated acceptance tests**

Add:

```python
    def test_full_signature_rejected_before_update_and_accepted_after(self):
        signature = self.full.sign(PAYLOAD)
        original = self.run_fixture(FIXTURE, "full", PAYLOAD, signature)
        updated = self.run_fixture(self.updated, "full", PAYLOAD, signature)
        self.assertEqual(1, original.returncode, original.stderr)
        self.assertEqual("INVALID", original.stdout.strip())
        self.assertEqual(0, updated.returncode, updated.stderr)
        self.assertEqual("VALID", updated.stdout.strip())

    def test_trial_signature_rejected_before_update_and_accepted_after(self):
        signature = self.trial.sign(PAYLOAD)
        original = self.run_fixture(FIXTURE, "trial", PAYLOAD, signature)
        updated = self.run_fixture(self.updated, "trial", PAYLOAD, signature)
        self.assertEqual(1, original.returncode, original.stderr)
        self.assertEqual(0, updated.returncode, updated.stderr)
```

- [ ] **Step 3: Add tamper and cross-profile rejection tests**

Add:

```python
    def test_updated_fixture_rejects_changed_payload(self):
        for profile, anchor in (("full", self.full), ("trial", self.trial)):
            with self.subTest(profile=profile):
                signature = anchor.sign(PAYLOAD)
                result = self.run_fixture(
                    self.updated, profile, PAYLOAD + b"-changed", signature)
                self.assertEqual(1, result.returncode, result.stderr)
                self.assertEqual("INVALID", result.stdout.strip())

    def test_updated_fixture_rejects_other_profile_signature(self):
        full_signature = self.full.sign(PAYLOAD)
        trial_signature = self.trial.sign(PAYLOAD)
        trial_with_full = self.run_fixture(
            self.updated, "trial", PAYLOAD, full_signature)
        full_with_trial = self.run_fixture(
            self.updated, "full", PAYLOAD, trial_signature)
        self.assertEqual(1, trial_with_full.returncode, trial_with_full.stderr)
        self.assertEqual(1, full_with_trial.returncode, full_with_trial.stderr)
```

- [ ] **Step 4: Run integration tests**

Run:

```bash
PYTHONPATH=src python3 -m unittest tests.test_anchor_fixture_integration -v
```

Expected: four tests pass. Key generation may take several seconds; no Stimulsoft assembly is loaded or modified.

- [ ] **Step 5: Commit the integration proof**

```bash
git add tests/test_anchor_fixture_integration.py
git commit -m "Test owned fixture anchor replacement"
```

---

### Task 5: Document Usage and Run Full Verification

**Files:**
- Modify: `src/sti_licensing/README.md`

**Interfaces:**
- Consumes: existing creator anchors and the built `StiAnchorFixture.dll`.
- Produces: exact build, update, and verification commands with an explicit clean-room boundary.

- [ ] **Step 1: Add owned-fixture documentation**

Add a section titled `Owned trust-anchor fixture` after the creator documentation. Include these commands:

```bash
# Build the repository-owned verifier fixture.
dotnet build src/sti_anchor_fixture/StiAnchorFixture.csproj

# Use public keys from an existing creator anchor directory.
PYTHONPATH=src python tools/licensing/patch_anchor_fixture.py \
  --input src/sti_anchor_fixture/bin/Debug/net10.0/StiAnchorFixture.dll \
  --output src/sti_anchor_fixture/bin/Debug/net10.0/StiAnchorFixture.local.dll \
  --anchors ./sti_anchors

# Verify raw payload/signature pairs through the updated fixture.
dotnet src/sti_anchor_fixture/bin/Debug/net10.0/StiAnchorFixture.local.dll \
  verify full DATA_BASE64 SIGNATURE_BASE64
```

State directly that the fixture is clean-room code implementing only generic RSA verification, contains no decompiled Stimulsoft source, cannot parse licenses, and that the updater rejects `Stimulsoft.Base.dll` because it lacks the owned marker and sentinels.

- [ ] **Step 2: Run all Python tests**

Run:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Expected: all fixture patcher and integration tests pass.

- [ ] **Step 3: Build both .NET projects used by the repository research tools**

Run:

```bash
dotnet build src/sti_anchor_fixture/StiAnchorFixture.csproj
dotnet build src/sti_diff_runner/StiDiffRunner.csproj
```

Expected: both builds succeed. The second command confirms the isolated fixture did not disturb the existing differential runner.

- [ ] **Step 4: Run the existing differential harness**

Run:

```bash
PYTHONPATH=src python3 -m sti_licensing.diff
```

Expected: the existing parity suite passes. If its external NuGet-cached DLL prerequisite is unavailable, record that exact skip/failure separately; do not weaken fixture tests.

- [ ] **Step 5: Check scope and working tree**

Run:

```bash
git diff --check
git status --short
git diff -- src/sti_anchor_fixture src/sti_licensing/fixture_patcher.py \
  tools/licensing/patch_anchor_fixture.py tests src/sti_licensing/README.md
```

Confirm no Stimulsoft binary, decompiled source, private PEM, generated anchor directory, `bin/`, or `obj/` artifact is tracked.

- [ ] **Step 6: Commit documentation**

```bash
git add src/sti_licensing/README.md
git commit -m "Document owned anchor fixture workflow"
```

- [ ] **Step 7: Report completion**

Report the files added, the clean-room safety boundary, test counts, .NET build results, and any differential-harness prerequisite failure. Include the exact fixture build and patch command, but do not claim or imply that the updater can modify vendor assemblies.
