# Stimulsoft Reports Engine Demo & Licensing Research

Single-file .NET 10 console application demonstrating the [Stimulsoft Reports
engine](https://www.stimulsoft.com/) (`Stimulsoft.Reports.Engine` 2026.3.2):
builds an in-memory `DataTable`, constructs a report template entirely in code
(title, header band, data band, footer band), renders it, and exports PDF +
PNG to `output/`.

The repository also hosts a licensing-research area: a byte-faithful Python
port of the Stimulsoft.Base licensing system, a .NET differential-testing
host, and standalone key-inspection/simulation tools. All key material is
generated locally with self-signed anchors; nothing here interoperates with
vendor-issued keys.

## Layout

```
Program.cs                  .NET demo: code-built report -> PDF + PNG
stimulsoft.csproj           net10.0, Stimulsoft.Reports.Engine 2026.3.2
src/sti_licensing/          sti-licensing Python package (see its README)
src/sti_diff_runner/        .NET host driving the real Stimulsoft.Base.dll
tools/licensing/            Standalone inspector + educational simulator
output/                     Exported report artifacts (created at runtime)
```

## Requirements

- .NET 10 SDK (for the demo app and the diff runner)
- Python 3.10+ with `cryptography>=41` (for the licensing tools and package)

## Running the report demo

```bash
dotnet run
```

The app builds a "Products" report from an in-memory `DataTable`, renders it,
and writes `output/ProductsReport.pdf` and `output/ProductsReport.png`.

**License key**: put your `StiLicense.Key` base-64 string in `LicenseKey` in
`Program.cs`. Only `Stimulsoft.Reports.Plus` or higher works with the engine
package. If the placeholder `YOUR_LICENSE_KEY_HERE` is left in place (or the
string is not valid base-64), the app runs in trial mode and the rendered
report carries a demo watermark.

## Licensing research

All key material is generated locally and signed by this repository's own RSA
anchors; nothing interoperates with vendor-issued keys.

- `tools/licensing/sti_key_inspector.py` — read-only inspector for existing
  license keys: decodes the container, reconstructs the check bytes, verifies
  the RSA signature against the public moduli (extractable from a real
  `Stimulsoft.Base.dll` with `--dll`).
- `tools/licensing/licensing_sim.py` — educational simulator that mints keys
  in the vendor format, signed by its own RSA anchors. Keys are structurally
  identical to vendor keys but never pass the engine's signature check.
- `tools/licensing/patch_dll_with_public_key.py` — rewrites the RSA
  verification moduli embedded as UTF-16LE base64 literals in a
  `Stimulsoft.Base.dll` with a public key you supply (e.g. one of this repo's
  sim anchors). Own the 4096-bit (full-key), 1024-bit (full-key, SHA-1) and
  2048-bit (trial) profiles by patching each with a matching-size key. Run
  once per profile; `--list` inspects without writing.
- `src/sti_licensing/` — `sti-licensing` Python package (src layout,
  `pyproject.toml` at repo root): a byte-faithful port of the
  `Stimulsoft.Base` licensing system for analysis and differential
  comparison. See `src/sti_licensing/README.md` for module layout, usage, and
  the differential-harness status.
- `src/sti_diff_runner/` — .NET 10 console host that calls the genuine
  `Stimulsoft.Base.dll` (public APIs directly, internal validators via
  reflection) over a JSONL stdin protocol. Driven by
  `python -m sti_licensing.diff`.

## Commands

| Task | Command |
|---|---|
| Run the demo | `dotnet run` |
| Build the demo | `dotnet build` |
| Differential licensing tests | `dotnet build src/sti_diff_runner/StiDiffRunner.csproj` then `PYTHONPATH=src python -m sti_licensing.diff` (expects the NuGet-cached `Stimulsoft.Base.dll`; override with `--dll`) |
| Analyze a key with the port | `PYTHONPATH=src python -m sti_licensing <keyfile> [--dll Stimulsoft.Base.dll]` |
| Mint locally-signed keys | `PYTHONPATH=src python -m sti_licensing.creator init [--legacy]` then `make` / `make-trial` / `verify` (anchors under `./sti_anchors/`, `--anchors DIR` to relocate) |

## Stimulsoft gotchas (non-obvious)

- **Code-built reports require an explicit dictionary data source**: calling
  `report.RegData(...)` alone is not enough for `DataBand` expressions like
  `{Products.Name}` to compile. You must also add a `StiDataTableSource` to
  `report.Dictionary.DataSources`, and the order matters: add to dictionary,
  set `.DataTable`, then call `.FillColumns()` (see `Program.cs:43-52`).
- **Band hierarchy**: components are placed via `page.Components.Add(band)`
  and text via `band.Components.Add(text)`; positions/sizes use `RectangleD`
  in report units (inches by default), not pixels.
- **Aggregates**: expressions like `{Sum(Products.Price)}` work in band text
  (used in the footer).
