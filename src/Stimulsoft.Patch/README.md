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
});
```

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

## Caveats

- **Process-wide effect.** RSA signature verification is redirected for the whole
  process. That is what the engine's gates need, but do not use this in a host that
  verifies unrelated signatures.
- **Vendor-signed assemblies required.** Every trial gate checks
  `typeof(StiLicense).AssemblyQualifiedName` for the vendor public-key token and forces
  trial mode when it does not match. Re-signed or rebuilt engine DLLs will bypass these
  patches.
- **Do not rename the synthetic owner.** `StiOptions` contains an obfuscated check that
  truncates rendering when the license owner contains both `board` and `all`.
- For analysis of how and why this works, see
  [`../harmony_test/HANDOFF.md`](../harmony_test/HANDOFF.md).
