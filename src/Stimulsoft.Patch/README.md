# Stimulsoft.Patch

Reusable library that removes the Stimulsoft Reports trial mechanism at runtime.
Targets **`net10.0`** and **`net472`**, so the same assembly serves modern .NET and
.NET Framework applications.

It patches the engine's licensing decisions instead of its output, so exports are the
engine's normal licensed output — nothing is stripped or post-processed. No license key
is required.

## Use it

Reference the project (or a local `dotnet pack` output):

```xml
<ProjectReference Include="path\to\Stimulsoft.Patch\Stimulsoft.Patch.csproj" />
```

Call `Apply()` **once at startup, before creating the first `StiReport`**:

```csharp
using Stimulsoft.Patch;

var patch = StiPatcher.Apply();
if (!patch.Patched)
    Console.WriteLine($"patch incomplete: {string.Join(", ", patch.Failures)}");
```

Harmony patches are process-wide, so applying early also covers lazily-loaded exporters.
`Apply()` is idempotent — repeat calls return the cached result.

### Options

Everything defaults to "trial removed", and logging defaults to **silent** — a library
should not write to its host:

```csharp
StiPatcher.Apply(new StiPatchOptions
{
    ForceSignatureVerification = true, // the load-bearing patch
    InstallLicenseKey = true,          // register the synthetic perpetual key
    BypassOwnerBlocklist = true,
    PinTrialClock = true,
    ClearLockoutGate = true,
    DefeatTamperDetection = true,      // stop the designer/viewer deleting the key
});
```

### Customizing the synthetic key

`InstallLicenseKey` registers a perpetual, multi-product key. Its identity fields can be
overridden; anything left out keeps the default, so configuring one field does not require
restating the rest:

```csharp
StiPatcher.Apply(new StiPatchOptions
{
    PerpetualKey = new StiPerpetualKeyOptions
    {
        Owner = "Acme Corp",
        ProductDescription = "Site license",
        UserName = "ops@example.com",
        ActivationDate = new DateTime(2021, 5, 5),
        StartDate = new DateTime(2021, 6, 6),
    },
});
```

| Property | Default |
| --- | --- |
| `Signature` | 512 zero bytes, Base64 |
| `Owner` | `Perpetual License` |
| `ProductDescription` | `Perpetual license` |
| `UserName` | `offline:perpetual@localhost` |
| `ActivationDate` | `2020-01-01` |
| `StartDate` | `2020-01-01` |

Null or blank values fall back to the default. Three guards keep a typo from producing a
key the engine rejects or truncates: an invalid Base64 signature, and a start date on or
after the fixed `2200-01-01` expiration, are reported and replaced by the default; so is an
owner that contains both "board" and "all" (the engine's obfuscated block). The expiration
and the product list are deliberately not configurable — the trial gates need a far-future
expiration and at least one product.

The same fields can come from the environment, which is handy in CI or for a deployment
that should not be rebuilt: `STI_LICENSE_SIGNATURE`, `STI_LICENSE_OWNER`,
`STI_LICENSE_DESCRIPTION`, `STI_LICENSE_USER`, `STI_LICENSE_ACTIVATION`,
`STI_LICENSE_START` (ISO 8601). `StiPatchOptions.FromEnvironment()` reads them
automatically.

### Logging

The patcher reports what it did as structured entries (`Level` + `Message`). Pick where
they go — the choice matters because not every host is a console app:

| `LogTarget` | behaviour | good for |
| --- | --- | --- |
| `None` (default) | nothing is emitted | libraries, production |
| `Console` | writes to stdout, `✓` / `!` / `ERROR:` prefixed | CLI tools |
| `Trace` | `Trace.WriteLine(msg, "Stimulsoft.Patch")`, so **existing listeners** collect it | ASP.NET / WPF / WinForms / services |
| `Sink` | forwards `StiPatchLogEntry` to `LogSink` | `ILogger`, Serilog, NLog, anything |

**Console app**

```csharp
StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Console));
```

**Web app (ASP.NET Core)** — no dependency on `Microsoft.Extensions.Logging`; adapt in one line
and keep levels, categories and scopes:

```csharp
var sink = StiPatchOptions.FromEnvironment(StiPatchLogTarget.Sink);
sink.LogSink = entry => logger.Log(
    entry.Level switch
    {
        StiPatchLogLevel.Error => LogLevel.Error,
        StiPatchLogLevel.Warning => LogLevel.Warning,
        StiPatchLogLevel.Debug => LogLevel.Debug,
        _ => LogLevel.Information,
    },
    "{Message}", entry.Message);

StiPatcher.Apply(sink);   // in Program.cs / Startup, before the first StiReport
```

**Windows desktop app** — `Trace` costs nothing and shows up in the debugger, a listener
you already configured, or a log file:

```csharp
StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Trace));
// optionally: Trace.Listeners.Add(new TextWriterTraceListener("patch.log"));
```

`StiPatchOptions.FromEnvironment(logTarget, sink)` also maps the A/B escape hatches onto
options: `STI_NO_SIGBYPASS=1` disables signature verification (the watermark comes back — a
negative control, not a supported mode) and `STI_NO_KEY=1` skips key installation.

Because `Apply()` is idempotent, the log target is fixed at the first call; configure it
before `Apply`, not afterwards.

### Versioning

The assembly, file and package versions **are the engine baseline** — this release is
`2026.4.4`, so `Stimulsoft.Patch.2026.4.4.nupkg` names exactly which engine it targets.
A release that only fixes the patcher keeps the baseline and bumps the revision
(`2026.4.4.1`); only a newly verified engine changes the baseline.

One MSBuild property (`StimulsoftBaseline`) drives the package reference, the version
stamps and `StiPatcher.VerifiedEngineVersion` (emitted as `AssemblyMetadata` and read back
at runtime), so the DLL version and the baseline it reports cannot drift apart.

## Check the result

`StiPatchResult` reports what happened:

| member | meaning |
| --- | --- |
| `Patched` | no patch or verification failed |
| `RsaMethodsPatched` | how many RSA verification methods were redirected (15 on .NET 10, 10 on 4.7.2) |
| `LicensedStateVerified` | the engine reports a licensed state for every gate input |
| `Failures` | what failed, if anything |

The patch targets are **engine-version specific** (verified against
`Stimulsoft.Reports.Engine` 2026.4.4). If you reference a different version, check
`Patched` and `Failures` instead of assuming it worked — that is why `Apply()` returns a
result rather than throwing.

## Engine versions

You do **not** retarget the library to use a newer engine, and you do not need a rebuild
either: `PackageReference` treats `Version` as a **minimum**, so if your app references
`Stimulsoft.Reports.Engine` 2027.x, NuGet resolves that version for the whole graph and
this library loads against it.

What you do need is verification. The patch is name- and shape-based, not version-locked:

| coupling | breaks if the engine… |
| --- | --- |
| `StiLicense`, `StiLicenseKey`, `StiLicenseProduct`, `StiProductIdent`, `StiTrialPhase`, `StiHeartbeat` (compile-time) | renames or removes these types — then you get a **build** error, which is the safe failure |
| `StiLicenseKeyValidator.GetLicenseKey/IsValidOnNetFramework/IsTrial/IsValid/…` (by name) | renames the validator or those members |
| `StiTrialState.GetPhase/GetDaysLeft` (by name) | renames or removes them |
| `StiLicenseConductor.ValidateHarmonyPatches/ValidateWrongLicenseKey` (by name, optional) | renames them — the patch then only logs a warning and the desktop designer reverts to trial state |
| `StiLicense.SetNewLicenseKey`, `StiLicenseKey.EncryptToString` (non-public, by name) | renames them |
| `Stimulsoft.Base.Crypto.RSA` (by type name) | renames the engine's hand-rolled verifier |
| every signature check going through `RSA.VerifyData`/`VerifyHash` | adds a gate using a *different* signature mechanism |

The first four are **self-diagnosing**: the patch either finds the hook or records a
failure in `Failures` and logs an error. The version check is self-diagnosing too —
`StiPatchResult.EngineVersion` reports what loaded, and `EngineVersionVerified` is false
when it is not the validated baseline, with a warning logged:

```
! engine 2027.1.0 is not the verified baseline 2026.4.4 - verify the output before relying on it
```

The last row is the one to watch: a future engine could verify signatures by some new
route that the RSA patch does not intercept. Nothing can detect that statically, so when
`EngineVersionVerified` is false, **export one report and confirm it has no watermark**
before trusting it in production. `tools/pdf_watermark_check.py` and
`tools/png_rows.py` in this repo do exactly that.

## Caveats

- **Process-wide effect.** RSA signature verification is redirected for the whole
  process. That is what the engine's gates need, but do not use this in a host that
  verifies unrelated signatures.
- **The desktop designer and viewer run a self-check that this patch trips by
  construction.** `StiLicenseConductor.ValidateHarmonyPatches()` treats any Harmony
  patch on an `rsa`/`crypto`/`license` type as tampering, and
  `ValidateWrongLicenseKey()` treats a forced-valid `RSA.VerifyData` as tampering; on a
  hit the window calls `StiLicense.SetNewLicenseKey(null, false)` and deletes the key.
  `DefeatTamperDetection` (default on) makes both report "clean". With it off you get a
  useful negative control: the designer keeps working but its **About box says
  "Trial Version"** while exports from the same process stay clean — a good reminder that
  "the export is clean" and "the app considers itself licensed" are different questions.
- **Vendor-signed assemblies required.** Every trial gate checks
  `typeof(StiLicense).AssemblyQualifiedName` for the vendor public-key token and forces
  trial mode when it does not match. Re-signed or rebuilt engine DLLs will bypass these
  patches.
- **Do not rename the synthetic owner.** `StiOptions` contains an obfuscated check that
  truncates rendering when the license owner contains both `board` and `all`.
- **Keep `ProductName` empty.** The synthetic key sets `ProductDescription` to
  `"Perpetual license"`, but a non-blank `StiLicenseKey.ProductName` is what switches
  `StiAboutForm` to its white-label layout, which hides the version and copyright lines.
  The stock About box for a licensed key is the one that reads as registered.
- For analysis of how and why this works, see
  [`../harmony_test/HANDOFF.md`](../harmony_test/HANDOFF.md).
