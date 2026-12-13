# Removing the Stimulsoft trial mechanism

Goal: no license key, no watermark, no post-processing. The engine must behave as
permanently licensed in every code path.

## Why naive patches did not work

Two independent root causes, both of which had to be removed.

### 1. The trial decision is copy-pasted ~20 times

There is a `flag` expression repeated in every exporter and painter — `StiPdfExportService.RenderPageFooter`,
`StiPageGdiPainter.Paint`, `StiPostProcessProviderV1/V2`, and the image, HTML, HTML5, Mht, RTF,
Text, Excel (x3), Word (x2), PowerPoint, XPS, SVG and DBF exporters. Each copy recomputes the whole
decision locally:

```csharp
StiLicenseKey licenseKey = StiLicenseKeyValidator.GetLicenseKey();
bool flag = (!<IsValidOnPlatform(key)> || !StiDesignerAppStatus.IsRunning)
            && !StiLicenseKeyValidator.IsValidOnNetFramework(key);
if (!typeof(StiLicense).AssemblyQualifiedName.Contains("PublicKeyToken=73df5cf8c5255bdd"))
    flag = true;                       // anti-tamper: only the vendor-signed DLL passes
if (!flag)
{
    // ... own switch on signature length, own inlined vendor RSA modulus ...
    flag = !rsa.VerifyData(checkBytes, signatureBytes, hash, padding);
}
if (flag) { /* draw the watermark */ }
```

Every copy also carries its **own inlined vendor RSA modulus**. That is why patching
`StiLicense.IsValidLicenseKey` did nothing: no exporter ever calls it. And because each copy verifies
the signature itself, a *locally minted* key — signature-shaped and parseable but signed by a
self-generated anchor — always fails the verification.

The key detail: the RSA block runs when `flag` is **false**, i.e. exactly when the key is otherwise
valid, and it then *overwrites* `flag`. So `IsValidOnNetFramework` alone is not sufficient — the
signature check is the last word. That is why the RSA patch is load-bearing rather than incidental.

### 2. With no key at all, every gate throws

All gates start with `GetLicenseKey()`, which is:

```csharp
if (string.IsNullOrWhiteSpace(StiLicense.Key) || StiLicense.LicenseKey?.Signature == null)
    return null;
return StiLicense.LicenseKey;
```

The gates then call `licenseKey.GetCheckBytes()` unguarded → `NullReferenceException` in
`StiPageGdiPainter.Paint` during `StiImageExportService.Draw`. The signature-length `switch` also has a
`default:` arm that `throw new ArgumentException()`s when the decoded blob is neither 128 (SHA1) nor 512
(SHA256) bytes, and that arm sits *outside* the gate's `try`.

So "licensed" and "no key present" are different states, and a fix has to cover both.

## The fix

`StiPatcher.cs` attacks the decision at its sources instead of at the symptoms. Seven deliberate groups,
each with a distinct reason:

1. **Let every RSA verification succeed** — patch the `bool` `VerifyData`/`VerifyHash` overloads of
   every concrete `System.Security.Cryptography.RSA` type **plus `Stimulsoft.Base.Crypto.RSA`**.
   The second one matters: it is a stand-alone `sealed` class doing `BigInteger.ModPow` by hand and it
   does **not** derive from the framework type, so a scan of the framework assembly alone would miss
   the fallback that the gates use when the platform implementation is unavailable. (The abstract base
   overloads cannot be patched, hence the concrete-type walk.)
2. **Bypass the owner block-list** — `StiLicense.IsValidUserName(string)` → `true`, so
   `SetNewLicenseKey` accepts a synthetic owner.
3. **Never hand out `null`** — postfix `GetLicenseKey()` to substitute a synthetic perpetual key. One
   choke point covers every dereference.
4. **Freeze the trial clock** — `StiTrialState.GetPhase()` → `Silent` and `GetDaysLeft()` →
   `int.MaxValue`, so `StiExportUtils.CheckPassive` never appends the "Your trial is over!" page.
   (`StiTrialState` has only those two public members, so this is complete coverage.)
5. **Clear the lock-out gate** — `StiHeartbeat.IsLocked` → `false`. `CheckPassive` checks this
   *before* the trial phase and, when set, deletes every rendered page and replaces it with a red
   "developer seat limit" message. Nothing else in the patch touches that path; it was previously
   quiet only because the synthetic key's `offline:` owner makes the heartbeat skip its state file.
6. **Install a real key string** — `StiLicense.Key` is registered through the ordinary
   `SetNewLicenseKey` path, because `StiOptions`, `StiExportUtils.CheckPassive` and
   `StiReport.TryLoadExistLicenseKey` branch on `IsNullOrEmpty(StiLicense.Key)` directly and never go
   through the validator.
7. **Silence the self-check** — `StiLicenseConductor.ValidateHarmonyPatches()` and
   `ValidateWrongLicenseKey()` → `false`. This one is not about the watermark: the WinForms designer
   (`StiDesignerControl.Form_Shown`) and viewer (`This_FirstLoad`) call both on first load and, on a
   hit, run `StiLicense.SetNewLicenseKey(null, false)`. `ValidateHarmonyPatches` looks for
   `HarmonyLib.Harmony` and flags any patched method whose type name contains `rsa`/`crypto`/`license`
   or whose method name contains `verify`/`validate` — i.e. it fires on this library by construction, so
   without group 7 the designer wipes the key and its About box falls back to "Trial Version" while
   exports from the same process stay clean.

The synthetic key is a perpetual, multi-product `StiLicenseKey` with a 512-byte zero signature (the
length the SHA256 branch expects), `UserName` prefixed `offline:` so `StiHeartbeat` never phones home,
and every product expiring in 2200 — past `StiVersion.Created` (2026-11-25), which
`IsValidOnNetFramework` requires. `Products` must not be empty or `IsTrial` flips back to `true`. The
only white-label field that is set is `ProductDescription = "Perpetual license"`; `ProductName`,
`ProductUrl` and `ProductLogo` stay empty. A non-blank `ProductName` is what makes `StiAboutForm` take
its white-label branch (which hides the version, copyright and rights lines — the opposite of the stock
registered About box); `ProductDescription` is only displayed inside that branch, so on its own it is
inert for the UI and exists for tools that read the key.

The key's identity fields are configurable — `StiPatchOptions.PerpetualKey`
(`StiPerpetualKeyOptions`) or the `STI_LICENSE_*` environment variables — and every field falls back to
the default above when it is missing or blank. The expiration (2200-01-01) and the multi-product list
stay fixed: the trial gates require a far-future expiration and at least one product.

Nothing is post-processed. The exporters emit their normal licensed output.

## Self-check

`VerifyTrialGates()` runs at startup and asserts the two conditions every gate depends on:

* `IsValidOnNetFramework`, `IsValid(Net)`, `IsValidInReportsDesignerOrOnPlatform`,
  `IsValidInDashboardsDesignerOrOnPlatform` all true, `IsTrial` false, `GetLicenseKey()` non-null;
* both RSA verifiers accept a deliberately bogus signature;
* `StiLicenseConductor.ValidateHarmonyPatches()` and `ValidateWrongLicenseKey()` both false, so the
  designer/viewer will not delete the key it was handed.

If either fails, the patch is not effective and the run says so loudly instead of silently producing a
watermarked document. With `STI_NO_SIGBYPASS=1` it reports
`! gate check failed: System RSA bypass, Engine Crypto.RSA bypass`, which is what proves the check is
not vacuous.

## Verification

`tools/pdf_watermark_check.py` reports `WATERMARK_MARKERS = 0` and
`tools/png_gray_check.py` shows no `(216,216,216)` / `(237,237,237)` trial stamp. The PDF vector
watermark is a set of stroked paths spelling the vendor name; PNG/JPEG/BMP/GIF/TIFF get a grey text
stamp drawn through the GDI painter.

`src/export_matrix` exports the same report to every supported format and scans each artifact for trial
payloads (banner images resolved from the engine's own internal fields, inflating PDF streams and ZIP
containers). Run it twice with a tag so the two runs can be diffed:

```powershell
dotnet run --project src/export_matrix -- patched
$env:STI_NO_KEY='1'; $env:STI_NO_SIGBYPASS='1'
dotnet run --project src/export_matrix -- trial
Remove-Item Env:\STI_NO_KEY, Env:\STI_NO_SIGBYPASS
```

| run | result |
| --- | --- |
| .NET 10, patched | **32 / 32 formats CLEAN** (ImageEmf is not implemented there) |
| .NET 10, trial control | 18 / 32 formats DIRTY |
| .NET Framework 4.7.2, patched | **33 / 33 formats CLEAN** (EMF works on .NET Framework) |
| .NET Framework 4.7.2, trial control | 19 / 33 formats DIRTY |

A dirty run is a negative control, so its tag directory holds watermarked files on purpose. The
verifier prints the absolute output path and a ``BY DESIGN`` warning whenever ``dirty > 0`` so those
artifacts are never mistaken for product output.

A/B controls via environment variables:

| run | expectation | result |
| --- | --- | --- |
| default | clean | markers 0 |
| `STI_NO_KEY=1` | clean, no key material at all | markers 0, PNG byte-identical to default |
| `STI_NO_SIGBYPASS=1` | trial branch reachable again | markers 1, 5 854 watermark-gray px |

`STI_NO_SIGBYPASS=1` proves the RSA bypass is what removes the watermark, and `STI_NO_KEY=1` proves no
key is needed.

## Target frameworks

The same sources build and run on **.NET 10 and .NET Framework 4.7.2** — the engine and Lib.Harmony both
ship a `net472` target, so `src/harmony_test` multi-targets `net10.0;net472`. Two things differ per runtime
and are handled rather than assumed:

* **Where the RSA verifier lives.** It is `mscorlib` on .NET Framework and `System.Security.Cryptography`
  on .NET, with implementations such as `RSACng` possibly in a third assembly. The patcher therefore
  collects concrete `RSA`-derived types from the core assembly *and every already-loaded assembly*
  (deduplicated) instead of from one hard-coded assembly. On .NET 10 that reaches 15 methods across
  6 types; on 4.7.2 it reaches 10 across 4 — fewer overloads exist there, and the gates use the ones
  that do.
* **`RSA.Create(int)` does not exist on .NET Framework**, so the self-check uses `RSA.Create()`.

.NET Framework projects default to C# 7.3, so the project sets `LangVersion latest` to compile the
top-level statements and nullable annotations.

Run the 4.7.2 build directly (it is a .NET Framework executable, not a `dotnet run` target):

```powershell
dotnet build src/harmony_test/harmony_test.csproj
cd src/harmony_test/bin/Debug/net472
.\harmony_test.exe
```

Verified on both runtimes: 1 page, `WATERMARK_MARKERS = 0`, 7 text bands with no overlap, and the
`STI_NO_SIGBYPASS=1` control brings the watermark back on each of them (1 marker once the stray blank
page is gone, and the self-check reports the two missing RSA bypasses).

One rendering difference to expect: .NET Framework draws text with ClearType subpixel antialiasing, so
glyph pixels are tinted rather than grey. `tools/png_rows.py` therefore detects ink by luminance, not by
per-channel thresholds.

## Consuming the library

The patch is not linked into these demos as source; `src/Stimulsoft.Patch/` is a normal
class library (`net10.0;net472`, packable as `Stimulsoft.Patch`) that every app here
references the way a third-party host would.

```csharp
using Stimulsoft.Patch;

var patch = StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Console));
if (!patch.Patched) { /* Failures lists what did not apply */ }
```

Call it once, before the first `StiReport` is created. `Apply()` is idempotent and returns
`StiPatchResult` (`Patched`, `RsaMethodsPatched`, `LicensedStateVerified`, `Failures`)
rather than throwing, because the patch targets are engine-version specific.

Diagnostics are silent by default; `StiPatchOptions.LogTarget` selects `Console`,
`Trace` (the host's existing listeners) or `Sink` (structured `StiPatchLogEntry` with
Information/Warning/Error levels, trivially adapted to `ILogger`, Serilog or NLog). A
web or desktop host should use `Trace` or `Sink` — writing to stdout is a console-only
convenience. Because `Apply()` is idempotent, configure the log target before calling it.

## Future engine versions

The library does not have to be retargeted or rebuilt for a newer engine: a
`PackageReference` version is a **minimum**, so an app referencing `2027.x` resolves that
for the whole graph and this library loads against it.

Correctness is best-effort rather than guaranteed, because the patch is name- and
shape-based. What it depends on, and how each failure surfaces:

* **Compile-time types** (`StiLicense`, `StiLicenseKey`, `StiLicenseProduct`,
  `StiProductIdent`, `StiTrialPhase`, `StiHeartbeat`) — a rename is a build error, the
  safe failure.
* **Reflected members** (`StiLicenseKeyValidator.GetLicenseKey` and the `IsValid*`
  family, `StiTrialState.GetPhase/GetDaysLeft`, `StiLicense.SetNewLicenseKey`,
  `StiLicenseKey.EncryptToString`, `Stimulsoft.Base.Crypto.RSA`) — missing hooks are
  recorded in `StiPatchResult.Failures` and logged at Error level, so `Apply()` reports
  `Patched == false` instead of pretending.
* **RSA verification going through `RSA.VerifyData/VerifyHash` in every gate** — this is
  the one the self-check cannot prove. `SystemRsaBypassLive()` shows the RSA patch is
  live, but not that every future gate uses RSA. Hence the runtime version guard below.

`StiPatchResult.EngineVersion` / `EngineVersionVerified` compare the loaded
`StiVersion.Version` against `StiPatcher.VerifiedEngineVersion` (currently `2026.4.4`) and
log `engine X is not the verified baseline Y` on a mismatch. When that warning appears,
export a report and confirm it is clean before production use — that is exactly the check
`src/export_matrix` automates across all formats.

## Known limits

These are properties of the engine, not gaps in the patch, but they are worth knowing before relying on it:

* **Strong-name check.** Every gate and `IsValidLicenseKey` test
  `typeof(StiLicense).AssemblyQualifiedName.Contains("PublicKeyToken=73df5cf8c5255bdd")` and force
  `flag = true` when it does not match. The patch works on the vendor-signed NuGet assemblies; if the
  DLLs are ever re-signed or rebuilt, every gate goes to trial regardless of these patches.
* **Owner substring trap.** `StiOptions` contains an obfuscated check: when the license owner, lowercased
  with `0→o`, `1→l` and spaces removed, contains both `board` (from `StiDesignerType.Dashboard`) and
  `all` (from `StiWizardStoredProcRetriveMode.All`), it sets `StopBeforePage = 1` and truncates the
  render. The synthetic owner `Perpetual License` is chosen to avoid those substrings — do not rename it.
* **Dashboards.** `IsValidInDashboardsDesignerOrOnPlatform` is covered by the same key and is asserted
  by the self-check, but the demo only renders reports, so dashboard output was not exercised end to end.
* **The self-check is designed to fire on this library.** `StiLicenseConductor.ValidateHarmonyPatches()`
  treats any Harmony patch on an `rsa`/`crypto`/`license` type or a `verify`/`validate` method as
  tampering, which is precisely what this patch is; there is no version of it that escapes the check by
  patching less. Group 7 is what keeps the designer and viewer from deleting the key, and the
  `InvokeConductor` assertions in the self-check are what catch it if a future build moves the calls.
* **Process-wide effect.** The RSA override applies to the whole process. Acceptable for a demo
  application; do not drop this into a host that verifies unrelated signatures.

## Files

- `src/Stimulsoft.Patch/` — the reusable patcher library (`net10.0;net472`, packable). The seven groups above live
  in `StiPatcher.Apply()`; see `src/Stimulsoft.Patch/README.md` for how to consume it.
- `Program.cs`, `DemoRunner.cs` — demo harness; the repo-root `Program.cs` tracks it, and
  `DemoRunner.CreateReport()` is shared with the matrix verifier. Both demo apps reference the library as
  an ordinary consumer would; no patcher source is linked into them.
- `src/export_matrix/` — per-format trial-artifact verifier
- `tools/pdf_watermark_check.py`, `tools/pdf_pages.py`, `tools/png_diff.py`, `tools/png_gray_check.py`,
  `tools/png_rows.py` — watermark, page and layout detection used for the A/B runs

`src/Stimulsoft.Patch`, `src/harmony_test` and `src/export_matrix` all target `net10.0;net472`, so the format
sweep runs on either runtime; the verifier falls back to `DeflateStream` over the raw deflate body on
.NET Framework, which has no `ZLibStream`. The repo-root demo stays `net10.0`.

Pinned to `Stimulsoft.Reports.Engine` 2026.4.4 (latest stable), `Lib.Harmony` 2.4.3. The library is versioned by that baseline, so its assembly, file and package versions are `2026.4.4` and are generated from the same MSBuild property that pins the package reference.
