# AGENTS.md

## Project overview

Single-file .NET 10 console application (`Program.cs`) demonstrating the Stimulsoft Reports engine (`Stimulsoft.Reports.Engine` 2026.3.2): builds an in-memory `DataTable`, constructs a report template in code (title, header band, data band, footer band), renders it, and exports PDF + PNG to `output/`.

Additionally hosts a licensing-research area (all key material is generated locally; nothing interoperates with vendor-issued keys):

- `tools/licensing/sti_key_inspector.py` — read-only inspector for existing license keys.
- `tools/licensing/licensing_sim.py` — educational simulator that mints keys in the vendor format signed by its own RSA anchors.
- `src/sti_licensing/` — `sti-licensing` Python package (src layout, `pyproject.toml` at root): byte-faithful port of the Stimulsoft.Base licensing system for analysis and differential comparison. See `src/sti_licensing/README.md`.
- `src/sti_diff_runner/` — .NET 10 console host that calls the genuine Stimulsoft.Base.dll (public APIs + reflected internals) over a JSONL stdin protocol; driven by `PYTHONPATH=src python -m sti_licensing.diff`.

## Commands

- Run: `dotnet run`
- Build: `dotnet build`
- Output files land in `output/` (created at runtime, relative to working directory).
- Differential licensing tests: `dotnet build src/sti_diff_runner/StiDiffRunner.csproj` then `PYTHONPATH=src python -m sti_licensing.diff` (expects the NuGet-cached Stimulsoft.Base.dll; override with `--dll`).
- Analyze a key with the port: `PYTHONPATH=src python -m sti_licensing <keyfile> [--dll Stimulsoft.Base.dll]`.
- Mint locally-signed keys: `PYTHONPATH=src python -m sti_licensing.creator init [--legacy]` then `make` / `make-trial` / `verify` (anchors under `./sti_anchors/`, `--anchors DIR` to relocate).

No test project, linter, or CI config exists in this repo beyond the differential harness.

## Project configuration

- `stimulsoft.csproj`: `Microsoft.NET.Sdk`, `OutputType=Exe`, `TargetFramework=net10.0`, ImplicitUsings and Nullable enabled. Requires a .NET 10 SDK.
- Top-level statements style: the whole app lives in `Program.cs` with no `Main` method or namespace; helper methods (e.g. `IsValidBase64`) are declared as local static functions at the bottom of the file.

## Stimulsoft gotchas (non-obvious)

- **License key**: `StiLicense.Key` must be a valid Base-64 string or the engine throws. `Program.cs` guards registration with `IsValidBase64` and otherwise runs in trial mode (report gets a demo watermark). Only the Stimulsoft.Reports.Plus tier (or higher) license works with the engine package.
- **Code-built reports require an explicit dictionary data source**: calling `report.RegData(...)` alone is not enough for `DataBand` expressions like `{Products.Name}` to compile. You must also add a `StiDataTableSource` to `report.Dictionary.DataSources`, and the order matters: add to dictionary, set `.DataTable`, then call `.FillColumns()` (see `Program.cs:43-52`).
- **Band hierarchy**: components are placed via `page.Components.Add(band)` and text via `band.Components.Add(text)`; positions/sizes use `RectangleD` in report units, not pixels.
- **Aggregates**: expressions like `{Sum(Products.Price)}` work in band text (used in the footer).

## Conventions

- `.gitignore` covers .NET, macOS, Windows, and AI-tool directories (`.cursor/`, `.claude/`, `.codex/`, etc.) per user preference recorded in `.commandcode/taste/taste.md`. Keep those exclusions intact and don't commit AI tool folders or `output/` artifacts.
