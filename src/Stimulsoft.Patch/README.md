# Stimulsoft.Patch

Removes the [Stimulsoft Reports](https://www.stimulsoft.com/) trial mechanism at
runtime — no license key, no watermark, no post-processing. Exports are the engine's
ordinary licensed output.

| | |
| --- | --- |
| **Targets** | `net10.0`, `net472` (.NET Framework 4.7.2 and later) |
| **Engine** | built against `Stimulsoft.Reports.Engine` **2026.4.4** (reference assemblies vendored in `libs/`) |
| **Package** | `Stimulsoft.Patch` (version = engine baseline; ships its own Harmony runtime) |
| **License** | MIT |

The library patches the engine's licensing *decisions* (the ~20 copy-pasted trial gates
and their shared sources) with [Harmony](https://github.com/pardeike/Harmony). Nothing
is stripped from the generated document: the exporters run their normal licensed path.

> This package contains no Stimulsoft assemblies. It does contain the Harmony runtime it
> needs, so the only assembly the host must supply is the Stimulsoft engine itself, which
> you obtain under Stimulsoft's own terms; you are responsible for complying with them.
> This project is not affiliated with Stimulsoft.

---

## Install

### From a local package

Build the package, then add it from the output directory:

```bash
dotnet pack src/Stimulsoft.Patch/Stimulsoft.Patch.csproj -c Release -o artifacts
dotnet add package Stimulsoft.Patch --version 2026.4.4 --source ./artifacts
```

`dotnet pack` writes `Stimulsoft.Patch.2026.4.4.nupkg` plus a symbols package
(`.snupkg`) with PDBs.

The package deliberately has **no NuGet dependencies**: it ships Harmony inside
`lib/net10.0` and `lib/net472`. The host application must reference
`Stimulsoft.Reports.Engine` itself (it normally already does):

```bash
dotnet add package Stimulsoft.Reports.Engine --version 2026.4.4
```

### From a project reference

If you keep this folder next to your app:

```xml
<ItemGroup>
  <ProjectReference Include="..\Stimulsoft.Patch\Stimulsoft.Patch.csproj" />
</ItemGroup>
```

The folder is self-contained: Harmony and the `Stimulsoft.Base` reference assemblies it
compiles against are vendored under `libs/`, and the license is in the folder, so
`dotnet build` works with the .NET SDK alone — no feed, package cache or network.

```
src/Stimulsoft.Patch/
├── libs/
│   ├── net10.0/   0Harmony.dll, Stimulsoft.Base.dll
│   └── net472/    0Harmony.dll, Stimulsoft.Base.dll
├── LICENSE
├── README.md
├── Stimulsoft.Patch.csproj
└── *.cs
```

`Stimulsoft.Base.dll` is compile-time only (`Private=false`); the host's engine supplies
it at runtime. `0Harmony.dll` is copied to the output and packed into the `.nupkg`.

### Requirements

- A **.NET 10** or **.NET Framework 4.7.2+** application. (The package does not target
  .NET 8/9; a .NET 8 or 9 host cannot consume these assets.)
- `Stimulsoft.Reports.Engine` — referenced by the **application**, not pulled in by the
  patch package. The library compiles against the vendored `Stimulsoft.Base` and binds to
  the engine assembly the host loads at runtime.
- A .NET 10 SDK (plus the .NET Framework 4.7.2 targeting pack for the `net472` target)
  to build the library; no NuGet feed is needed (the reference assemblies are vendored).
- No license key, activation call or network access.

---

## Quick start

Call `Apply()` **once, before the first `StiReport` is created**, and check the result:

```csharp
using Stimulsoft.Patch;

var patch = StiPatcher.Apply();

if (!patch.Patched || !patch.LicensedStateVerified)
{
    throw new InvalidOperationException(
        $"Stimulsoft.Patch did not apply cleanly on engine {patch.EngineVersion}: " +
        string.Join("; ", patch.Failures));
}
```

That is the whole setup. Harmony patches are process-wide, so applying early also covers
exporters and designers that load lazily. `Apply()` is idempotent: later calls return the
first result — including the logging configuration, which is therefore fixed by the first
call.

### Console app

```csharp
// Program.cs — before any StiReport is constructed
StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Console));
```

### ASP.NET Core

```csharp
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

var logger = app.Services.GetRequiredService<ILoggerFactory>()
    .CreateLogger("Stimulsoft.Patch");

var options = StiPatchOptions.FromEnvironment(StiPatchLogTarget.Sink);
options.LogSink = entry => logger.Log(
    entry.Level switch
    {
        StiPatchLogLevel.Error => LogLevel.Error,
        StiPatchLogLevel.Warning => LogLevel.Warning,
        StiPatchLogLevel.Debug => LogLevel.Debug,
        _ => LogLevel.Information,
    },
    "{Message}", entry.Message);

StiPatcher.Apply(options);

app.MapGet("/report", () => /* render/export */);
app.Run();
```

### WinForms

```csharp
[STAThread]
private static void Main()
{
    // First statement: several sample forms build their report in the constructor.
    StiPatcher.Apply();

    ApplicationConfiguration.Initialize();   // .NET 6+
    Application.Run(new MainForm());
}
```

On .NET Framework use the classic `Application.EnableVisualStyles()` /
`Application.SetCompatibleTextRenderingDefault(false)` pair instead.

### WPF

```csharp
protected override void OnStartup(StartupEventArgs e)
{
    StiPatcher.Apply();
    base.OnStartup(e);
}
```

### Libraries and plugin hosts

Let the **host application** call `Apply()` at startup. Do not hide it in a static
constructor: Harmony patches are process-wide and must be installed before any component
can create a `StiReport`. A `[ModuleInitializer]` works only if you control load order.

---

## What it changes

| # | Target | Effect |
| --- | --- | --- |
| 1 | every concrete `System.Security.Cryptography.RSA.VerifyData`/`VerifyHash` **and** `Stimulsoft.Base.Crypto.RSA` | signature verification returns `true`; this is the load-bearing patch, because each exporter re-verifies the key against its own inlined vendor modulus |
| 2 | `StiLicenseKeyValidator.GetLicenseKey()` | never returns `null` — a synthetic perpetual key is substituted, so no gate dereferences a missing key and `IsTrial` is `false` |
| 3 | `StiLicense.IsValidUserName(string)` | owner block-list bypassed so `SetNewLicenseKey` accepts the synthetic owner |
| 4 | `StiLicense.SetNewLicenseKey` (invoked once) | installs a real key string, because several subsystems branch on `string.IsNullOrEmpty(StiLicense.Key)` |
| 5 | `StiTrialState.GetPhase()` / `GetDaysLeft()` | pinned to `Silent` / `int.MaxValue`, so the "Your trial is over!" page is never added |
| 6 | `StiHeartbeat.IsLocked` / `LockoutDate` | forced `false` / `null`, so the seat-limit page and dialog never appear |
| 7 | `StiLicenseConductor.ValidateHarmonyPatches()` / `ValidateWrongLicenseKey()` | the WinForms designer/viewer self-check reports "clean" instead of deleting the key |

Everything happens in memory. No engine file on disk is modified.

---

## Options

All defaults already mean "trial fully removed". Change them only for a negative control
or a host-specific setup:

```csharp
StiPatcher.Apply(new StiPatchOptions
{
    ForceSignatureVerification = true,
    InstallLicenseKey = true,
    BypassOwnerBlocklist = true,
    PinTrialClock = true,
    ClearLockoutGate = true,
    DefeatTamperDetection = true,
});
```

| Property | Default | Meaning |
| --- | --- | --- |
| `ForceSignatureVerification` | `true` | Force RSA verification to succeed. Turning it off re-enables the engine's checks and the watermark returns — a diagnostic, not a supported mode. |
| `InstallLicenseKey` | `true` | Register the synthetic perpetual key through `StiLicense`. Off leaves `StiLicense.Key` empty. |
| `BypassOwnerBlocklist` | `true` | `StiLicense.IsValidUserName` → `true`. |
| `PinTrialClock` | `true` | Trial phase `Silent`, days left `int.MaxValue`. |
| `ClearLockoutGate` | `true` | `StiHeartbeat.IsLocked` → `false`, `LockoutDate` → `null`. |
| `DefeatTamperDetection` | `true` | Neutralise the designer/viewer self-check. Off is only useful as a negative control. |
| `LogTarget` | `None` | Where diagnostics go (see below). |
| `LogSink` | `null` | Receives `StiPatchLogEntry` when `LogTarget` is `Sink`. |
| `PerpetualKey` | `null` | Overrides for the synthetic key (see below). |

`StiPatchOptions.FromEnvironment(logTarget, sink)` reads the escape hatches:
`STI_NO_SIGBYPASS=1` disables signature forcing and `STI_NO_KEY=1` skips key
installation. Both are for A/B testing — the patched path is the default.

---

## Result and verification

`Apply()` returns a `StiPatchResult` rather than throwing, because the patch targets are
engine-specific:

| Member | Meaning |
| --- | --- |
| `Patched` | no patch or verification failed |
| `LicensedStateVerified` | the engine reports a licensed state for every gate input |
| `EngineVersionVerified` | the loaded engine matches the validated baseline |
| `EngineVersion` | the engine version actually loaded |
| `RsaMethodsPatched` | how many RSA methods were redirected (15 on .NET 10, 10 on .NET Framework) |
| `Failures` | anything that failed; empty on success |

`LicensedStateVerified` is a runtime assertion: the library probes every gate condition
(product validity, `IsTrial`, both RSA implementations, the trial clock, the lock-out gate
and the self-check) after patching. A clean result is stronger than scanning one export.

For an end-to-end check, export a report and confirm there is no watermark. The repository
ships the same helpers used to validate it:

- `python tools/pdf_watermark_check.py <file.pdf>` — trial markers in a PDF
- `python tools/png_rows.py <file.png>` — text bands/layout in a PNG
- `dotnet run --project src/export_matrix -- patched` — every export format, both runtimes

---

## Logging

A library should not write to its host, so the default is silent (`None`). Diagnostics are
structured (`Level` + `Message`); pick the destination once:

| `LogTarget` | Behaviour | Good for |
| --- | --- | --- |
| `None` (default) | nothing is emitted | libraries, production |
| `Console` | stdout with `✓` / `!` / `ERROR:` prefixes | CLI tools, demos |
| `Trace` | `Trace.WriteLine(msg, "Stimulsoft.Patch")`; existing listeners collect it | ASP.NET, WPF, WinForms, services |
| `Sink` | forwards `StiPatchLogEntry` to `LogSink` | `ILogger`, Serilog, NLog, anything else |

Console:

```csharp
StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Console));
```

Desktop / service (no logger dependency, shows up in the debugger or a configured
listener):

```csharp
StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Trace));
// optionally: Trace.Listeners.Add(new TextWriterTraceListener("stimulsoft-patch.log"));
```

Because `Apply()` is idempotent, set the log target before the first call.

---

## Customizing the synthetic key

`InstallLicenseKey` registers a perpetual, multi-product key. Its identity fields can be
overridden; anything omitted keeps the default, so configuring one field does not require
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

Null or blank values fall back to the default. Guards keep a typo from producing a key the
engine rejects: an invalid Base64 signature, and a start date on or after the fixed
`2200-01-01` expiration, are reported and replaced by the default — as is an owner that
contains both `board` and `all` (the engine's obfuscated block). The expiration and the
product list are deliberately not configurable; the gates require a far-future expiration
and at least one product.

The same fields can come from the environment, which is handy in CI or for deployments
that must not be rebuilt: `STI_LICENSE_SIGNATURE`, `STI_LICENSE_OWNER`,
`STI_LICENSE_DESCRIPTION`, `STI_LICENSE_USER`, `STI_LICENSE_ACTIVATION`,
`STI_LICENSE_START` (ISO 8601). `StiPatchOptions.FromEnvironment()` reads them
automatically.

---

## Versioning and engine compatibility

The assembly, file and package versions **are the engine baseline**: this release is
`2026.4.4`, so `Stimulsoft.Patch.2026.4.4.nupkg` names exactly which engine it targets. A
release that only fixes the patcher keeps the baseline and bumps the revision
(`2026.4.4.1`); only a newly verified engine changes the baseline.

One MSBuild property (`StimulsoftBaseline`) drives the vendored reference assemblies, all
version stamps and `StiPatcher.VerifiedEngineVersion` (emitted as `AssemblyMetadata`, read
back at runtime), so the DLL version and the baseline it reports cannot drift apart.

### Using a newer engine

You do not retarget or rebuild the library: it compiles against the vendored
`Stimulsoft.Base` 2026.4.4 reference assembly, but at runtime it binds to whatever
`Stimulsoft.Base` the host has loaded. If your app references
`Stimulsoft.Reports.Engine` 2027.x, that assembly is the one the patch operates on.

What you do need is verification. The patch is name- and shape-based, not version-locked:

| Coupling | Breaks if the engine… |
| --- | --- |
| `StiLicense`, `StiLicenseKey`, `StiLicenseProduct`, `StiProductIdent`, `StiTrialPhase`, `StiHeartbeat` (compile-time) | renames or removes these types — a **build** error, the safe failure |
| `StiLicenseKeyValidator.GetLicenseKey/IsValidOnNetFramework/IsTrial/IsValid/…` (by name) | renames the validator or those members |
| `StiTrialState.GetPhase/GetDaysLeft` (by name) | renames or removes them |
| `StiHeartbeat.IsLocked`/`LockoutDate` (by name) | renames them |
| `StiLicenseConductor.ValidateHarmonyPatches/ValidateWrongLicenseKey` (optional) | renames them — the desktop designer/viewer reverts to trial state |
| `StiLicense.SetNewLicenseKey`, `StiLicenseKey.EncryptToString` (non-public, by name) | renames them |
| `Stimulsoft.Base.Crypto.RSA` (compile-time, and by name when patching) | renames the engine's hand-rolled verifier — a **build** error, the safe failure |
| every signature check going through `RSA.VerifyData`/`VerifyHash` | adds a gate that verifies signatures by some other route |

All but the last row are self-diagnosing: compile-time couplings fail the build, and
lookups by name either find the hook or record a failure in `Failures` and log an error.
The version check is self-diagnosing too:

```
! engine 2027.1.0 is not the verified baseline 2026.4.4 - verify the output before relying on it
```

The last row is the one to watch. When `EngineVersionVerified` is false, **export one
report and confirm it has no watermark** before trusting it in production.

### Upgrading safely

1. Bump `StimulsoftBaseline` in `Stimulsoft.Patch.csproj` to the engine version you use.
2. Replace `libs/net10.0/Stimulsoft.Base.dll` and `libs/net472/Stimulsoft.Base.dll` with
   that engine build's assemblies (and `0Harmony.dll` if a newer Harmony is required).
3. Rebuild and pack; run the repository's demo or your own export.
4. Check `Patched`, `LicensedStateVerified` and `EngineVersionVerified`.
5. Scan the exported PDF/PNG for watermark markers.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `Patched` is false, `Failures` mentions `not found` | engine version changed and a hook moved | use the matching package release, or report the engine version |
| Watermark still appears | `ForceSignatureVerification` off; engine newer than the baseline; engine DLL rebuilt/re-signed | enable the switch, check `EngineVersionVerified`, use the vendor-signed engine |
| `NullReferenceException` in an exporter | `GetLicenseKey` postfix did not apply | inspect `Failures`; check engine version |
| Seat-limit dialog at startup | lock-out patch did not apply, or a stale `LockoutDate` | check `Failures` for `StiHeartbeat` |
| Designer's About box says "Trial Version" | `DefeatTamperDetection` off, or a designer/viewer window opened before `Apply()` | enable it and call `Apply()` first |
| Build error on `StiLicense`/`StiLicenseKey` | engine removed/renamed a compile-time type | update the library baseline and rebuild |
| `NU1202` when referencing from .NET 8/9 | package only targets `net10.0`/`net472` | use a .NET 10 host (or target `net472`) |
| Process-wide signature checks now return `true` | by design — see limitations | do not host this in a process that verifies unrelated signatures |

---

## Limitations

- **Process-wide effect.** RSA signature verification is redirected for the whole process.
  That is what the engine's gates need, but do not load this library into a host that
  verifies unrelated signatures.
- **Vendor-signed engine required.** Every gate checks
  `typeof(StiLicense).AssemblyQualifiedName` for the vendor public-key token and forces
  trial mode when it does not match. Re-signed or rebuilt engine DLLs bypass these
  patches.
- **Trimming/AOT unsupported.** Patch targets are located by reflection (and Harmony),
  which needs the engine assemblies intact.
- **Designer/viewer self-check.** `DefeatTamperDetection` exists because the WinForms
  front ends treat any Harmony patch on an `rsa`/`crypto`/`license` type as tampering and
  would otherwise delete the installed key. Leave it on.
- **Do not rename the synthetic owner.** `StiOptions` contains an obfuscated check that
  truncates rendering when the owner contains both `board` and `all`.
- **Keep `ProductName` empty.** A non-blank `StiLicenseKey.ProductName` switches
  `StiAboutForm` to its white-label layout and hides the version/copyright lines. The
  library sets only `ProductDescription`, which leaves the stock About box.
- For the full root-cause analysis, known limits and the negative-control procedure, see
  [HANDOFF.md](https://github.com/masroore/stimulsoft-base/blob/master/src/harmony_test/HANDOFF.md).

---

## Building from source

```bash
dotnet build src/Stimulsoft.Patch/Stimulsoft.Patch.csproj -c Release
dotnet pack  src/Stimulsoft.Patch/Stimulsoft.Patch.csproj -c Release -o artifacts
```

Neither command needs a NuGet feed or a populated package cache: the reference assemblies
are in `libs/`. The package contains both target frameworks, XML documentation, this
README, the license and the matching `0Harmony.dll` per framework, plus a `.snupkg` with
PDBs. Public APIs carry XML docs, so consumers get IntelliSense without opening the source.

## License

[MIT](https://github.com/masroore/stimulsoft-base/blob/master/LICENSE). Not affiliated
with Stimulsoft. The package contains no Stimulsoft assemblies and grants no Stimulsoft
license; use of the engine is governed by Stimulsoft's own terms.
