# Stimulsoft Reports Engine Demo & Licensing Research

A .NET 10 console application demonstrating the [Stimulsoft Reports
engine](https://www.stimulsoft.com/) (`Stimulsoft.Reports.Engine` 2026.4.4): builds an
in-memory `DataTable`, constructs a report template entirely in code (title, header,
data and footer bands), renders it, and exports PDF + PNG to `output/`.

**No license key is required.** The engine's trial mechanism is removed at runtime by a
reusable library, [`src/Stimulsoft.Patch/`](src/Stimulsoft.Patch/README.md), so exports
are the engine's ordinary licensed output — nothing is stripped or post-processed. The
same library also targets **.NET Framework 4.7.2**, and its diagnostics are configurable
(silent, console, `Trace`, or any logger).

The repository also hosts a licensing-research area: a byte-faithful Python port of the
Stimulsoft.Base licensing system, a .NET differential-testing host, and standalone
key-inspection/simulation tools. All key material is generated locally with self-signed
anchors; nothing here interoperates with vendor-issued keys.

## Layout

```
Program.cs                     Demo entry: applies the patch, then renders/exports
src/Stimulsoft.Patch/          Self-contained patcher library (net10.0;net472, vendored libs/)
src/harmony_test/              Demo runner, root-cause write-up, 4.7.2 harness
src/export_matrix/             Exports every format and scans for trial artifacts
src/sti_licensing/             sti-licensing Python package (see its README)
src/sti_diff_runner/           .NET host driving the real Stimulsoft.Base.dll
tools/licensing/               Standalone inspector + educational simulator
tools/pdf_*.py, png_*.py       Watermark, page and layout verification helpers
samples/                       Official WinForms demo suite, recreated and patched
output/                        Exported report artifacts (created at runtime)
artifacts/                     NuGet package output from `dotnet pack`
LICENSE                        MIT (applies to this repository)
```

## Requirements

- .NET 10 SDK (demo, library, verifier)
- .NET Framework 4.7.2 targeting pack + runtime (only for the `net472` targets)
- Python 3.10+ with `cryptography>=41` for the licensing tools, and `Pillow` for the
  image checks

## Running the report demo

```bash
dotnet run
```

The app applies the patch, builds a "Products" report from an in-memory `DataTable`,
renders it, and writes `output/ProductsReport.pdf` and `output/ProductsReport.png`. Both
files are deleted before export and then reported with size and write time, so a stale
file from an earlier run can never be mistaken for fresh output.

How the trial mechanism is defeated, why it takes seven patch groups, and what the known
limits are: [`src/harmony_test/HANDOFF.md`](src/harmony_test/HANDOFF.md).

## Using the patcher in another project

`src/Stimulsoft.Patch` is a self-contained NuGet library (`net10.0` + `net472`) with its
reference assemblies vendored under `libs/`, so it builds with the .NET SDK alone. Pack
it, then reference it like any other package:

```bash
dotnet pack src/Stimulsoft.Patch/Stimulsoft.Patch.csproj -c Release -o artifacts
dotnet add package Stimulsoft.Patch --version 2026.4.4 --source ./artifacts
```

The package has no NuGet dependencies (it ships Harmony), so the application keeps its own
`Stimulsoft.Reports.Engine` reference — which is what the patch operates on at runtime.

Call `StiPatcher.Apply()` once at startup, before the first `StiReport`, and check the
result:

```csharp
using Stimulsoft.Patch;

var patch = StiPatcher.Apply();
if (!patch.Patched || !patch.LicensedStateVerified)
    throw new InvalidOperationException(string.Join("; ", patch.Failures));
```

The package id, versioning scheme, options, logging adapters, engine compatibility matrix
and troubleshooting table are documented in
[`src/Stimulsoft.Patch/README.md`](src/Stimulsoft.Patch/README.md) — that file is also the
package README shown on a NuGet feed.

## WinForms samples

The official [Stimulsoft WinForms
samples](https://github.com/stimulsoft/Samples-Reports.NET-for-WinForms) are recreated
under `samples/` with the patcher wired in, so they run without a license key:

| Vendor folder           | Here            | Framework          | Demos |
| ----------------------- | --------------- | ------------------ | ----- |
| `NET 8.0`               | `samples/net10` | `net10.0-windows`  | 9     |
| `NET Framework 4.7.2`   | `samples/net472`| `net472`           | 30    |

Only `net10.0` and `net472` are targeted — no `net8.0`. Every demo opens through
`samples/Common`, which applies `StiPatcher.Apply()` before the form constructor runs
(several vendor forms build their report there), and accepts `--smoke`: open, click the
primary button, exit with a status code. `samples/smoke-test.ps1` drives all 39 demos;
the suite currently reports 39/39 ok.

```powershell
dotnet build samples\Samples.sln
pwsh -NoProfile -File samples\smoke-test.ps1
```

What was adapted per demo — SDK-style projects, re-based asset paths, re-embedded
templates, the `--smoke` switch — is documented in
[`samples/README.md`](samples/README.md).

## Verifying an export

| Check | Command |
|---|---|
| Watermark markers in a PDF | `python tools/pdf_watermark_check.py <file.pdf>` |
| Page count, page size, blank pages | `python tools/pdf_pages.py <file.pdf>` |
| Text bands and collisions in a PNG | `python tools/png_rows.py <file.png>` |
| Trial stamp pixels | `python tools/png_gray_check.py <file.png>` |
| Pixel diff between two renders | `python tools/png_diff.py <a.png> <b.png>` |
| All formats, both runtimes | `dotnet run --project src/export_matrix -- patched` |

A "dirty" sweep run is the negative control: those artifacts carry watermarks **on
purpose**, and the tool prints its output path plus a warning so they are not mistaken
for product output.

## Licensing research

All key material is generated locally and signed by this repository's own RSA anchors;
nothing interoperates with vendor-issued keys.

- `tools/licensing/sti_key_inspector.py` — read-only inspector for existing license
  keys: decodes the container, reconstructs the check bytes, verifies the RSA signature
  against the public moduli (extractable from a real `Stimulsoft.Base.dll` with `--dll`).
- `tools/licensing/licensing_sim.py` — educational simulator that mints keys in the
  vendor format, signed by its own RSA anchors. Keys are structurally identical to vendor
  keys but never pass the engine's signature check — which is exactly why the runtime
  patch exists.
- `tools/licensing/patch_dll_with_public_key.py` — rewrites the RSA verification moduli
  embedded as UTF-16LE base64 literals in a `Stimulsoft.Base.dll` with a public key you
  supply. Run once per profile (4096-bit full-key, 1024-bit SHA-1, 2048-bit trial);
  `--list` inspects without writing.
- `src/sti_licensing/` — `sti-licensing` Python package (src layout, `pyproject.toml` at
  repo root): a byte-faithful port of the `Stimulsoft.Base` licensing system for analysis
  and differential comparison. See `src/sti_licensing/README.md`.
- `src/sti_diff_runner/` — .NET 10 console host that calls the genuine
  `Stimulsoft.Base.dll` (public APIs directly, internal validators via reflection) over a
  JSONL stdin protocol. Driven by `python -m sti_licensing.diff`.

## Commands

| Task | Command |
|---|---|
| Run the demo | `dotnet run` |
| Build everything | `dotnet build stimulsoft.slnx` |
| Build the WinForms samples | `dotnet build samples/Samples.sln` |
| Smoke-test all 39 samples | `pwsh -NoProfile -File samples/smoke-test.ps1` |
| Pack the patcher library | `dotnet pack src/Stimulsoft.Patch/Stimulsoft.Patch.csproj -c Release -o artifacts` (`.nupkg` + `.snupkg`) |
| Run on .NET Framework 4.7.2 | `dotnet build src/harmony_test/harmony_test.csproj` then run `src/harmony_test/bin/Debug/net472/harmony_test.exe` |
| Format sweep (both runtimes) | `dotnet run --project src/export_matrix -- patched` |
| A/B negative control | set `STI_NO_KEY=1` and `STI_NO_SIGBYPASS=1`, rerun, expect watermarks |
| Differential licensing tests | `dotnet build src/sti_diff_runner/StiDiffRunner.csproj` then `PYTHONPATH=src python -m sti_licensing.diff` |
| Analyze a key with the port | `PYTHONPATH=src python -m sti_licensing <keyfile> [--dll Stimulsoft.Base.dll]` |
| Mint locally-signed keys | `PYTHONPATH=src python -m sti_licensing.creator init [--legacy]` then `make` / `make-trial` / `verify` (anchors under `./sti_anchors/`) |

`STI_NO_SIGBYPASS=1` deliberately re-enables the engine's signature checks: the watermark
returns, which is how the patch is proven to be what suppresses it. It is a diagnostic,
not a supported mode — the library prints that the watermark **will** be drawn.

## Stimulsoft gotchas (non-obvious)

- **Code-built reports require an explicit dictionary data source**: calling
  `report.RegData(...)` alone is not enough for `DataBand` expressions like
  `{Products.Name}` to compile. You must also add a `StiDataTableSource` to
  `report.Dictionary.DataSources`, and the order matters: add to dictionary, set
  `.DataTable`, then call `.FillColumns()` (see `src/harmony_test/DemoRunner.cs`).
- **Bands flow, loose components do not**: the engine stacks bands sequentially from the
  top of the page and ignores a plain component's `Top`, so a bare `StiText` added to the
  page is overlapped by the first band. The title lives in a `StiReportTitleBand`.
- **`new StiReport()` already contains a page**: the constructor registers a default
  Letter-sized page, so adding your own yields two pages and every export starts with a
  blank one. Clear `Pages` and `RenderedPages` first.
- **Band hierarchy**: components are placed via `page.Components.Add(band)` and text via
  `band.Components.Add(text)`; positions/sizes use `RectangleD` in report units (inches by
  default), not pixels.
- **Aggregates**: expressions like `{Sum(Products.Price)}` work in band text (used in the
  footer).
- **Patch targets are version-specific**: they were verified against
  `Stimulsoft.Reports.Engine` 2026.4.4. `StiPatcher.Apply()` returns a `StiPatchResult`, so
  a host on another engine version can detect that the patch did not fully apply instead
  of silently shipping a watermarked report.

## License

MIT — see [`LICENSE`](LICENSE). This repository is not affiliated with Stimulsoft; the
engine remains licensed under Stimulsoft's own terms.
