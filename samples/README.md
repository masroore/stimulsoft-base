# Stimulsoft WinForms samples, recreated

The official WinForms samples from
[stimulsoft/Samples-Reports.NET-for-WinForms](https://github.com/stimulsoft/Samples-Reports.NET-for-WinForms),
brought into this repository and wired to [`Stimulsoft.Patch`](../src/Stimulsoft.Patch) so
they run without a license key.

| Vendor folder           | This repository | Target framework   | Projects |
| ----------------------- | --------------- | ------------------ | -------- |
| `NET 8.0`               | `samples/net10` | `net10.0-windows`  | 9        |
| `NET Framework 4.7.2`   | `samples/net472`| `net472`           | 30 + 1   |

The `+1` is not a vendor demo: **Blank Report Designer** (`samples/net472`) hosts an empty
`StiReport` with no template and no form of its own, and is the project the licensed-state
check runs against. `Blank_Report_Designer.exe --about` opens the designer, invokes its
About command by reflection, prints every label it finds, writes `about.png` next to the
executable and exits 0 only when the dialog reads as registered — no "Trial Version" and
a visible `Version: …` line. `--smoke` just opens and closes the designer.

Only `net10.0` and `net472` are targeted — there is no `net8.0` project here. The vendor
`NET 8.0` tree is the modern source variant of the same demos; it is retargeted to
`net10.0-windows` (the WinForms flavour of `net10.0`, required by `UseWindowsForms`), so the
code stays as the vendor wrote it while building on the framework this repository already
uses.

Current state on the development machine: all 39 vendor projects plus **Blank Report
Designer** (and the shared launcher and the patch library) build with 0 warnings / 0
errors. `smoke-test.ps1` covers the vendor demos; the licensed-state check is
`Blank_Report_Designer.exe --about` (see above), which is the only way to reach the
designer's About dialog without a human clicking the menu.
The 1,950-page PDF that "Exporting Many Files to Single PDF" writes carries no trial
markers, which is the same check the repository's export matrix performs.

## Layout

```
samples/
  Common/                  Samples.Common — shared launcher (applies the patch)
  net10/<Demo>/            one SDK-style project per vendor "NET 8.0" demo
  net472/<Demo>/           one SDK-style project per vendor ".NET Framework 4.7.2" demo
  Samples.sln              all 39 vendor demos plus the licensed-state check, the shared
                           launcher and the patch library
  Directory.Build.props    shared project settings (TFMs, packages, analyzer switches)
  Directory.Build.targets  asset copying (templates, data, localization, fonts)
  convert-vendor-samples.ps1  re-imports from a clone of the vendor repository
  make-solution.ps1        regenerates Samples.sln from the folders on disk
  smoke-test.ps1           runs every demo headlessly (see below)
```

## What was adapted, per demo

1. **Project file.** The vendor projects are `packages.config`/hint-path era projects (or
   SDK-style with a single `net8.0-windows` TFM). Each demo now has an SDK-style project
   that references `Stimulsoft.Reports.Net` 2026.4.4 via `PackageReference`, plus
   `Npgsql` for "Using a Custom Data Adapter" (5.0.18 on net10, 4.0.17 on net472, as the
   vendor used).
2. **Entry point.** `Application.Run(new Form1())` became
   `Samples.Common.DemoRuntime.Run(() => new Form1())`. `DemoRuntime` calls
   `StiPatcher.Apply()` *before* the form is constructed — several vendor forms build or
   load a report in their constructor — and switches the working directory to the
   executable folder.
3. **Assets.** Report templates, JSON/XML data, XSD schemas, fonts and images are copied
   next to the executable (`Directory.Build.targets`), and the vendor's `..\Data\...`
   literals were rebased onto the output folder. Assets the vendor project embedded
   (`.mrt`, `.mdc`, `.gif`, `ReportsEn/ReportsRu.xml`) are embedded again under the same
   manifest names, because the demos look those up by name.
4. **Resource naming.** `EmbeddedResourceUseDependentUponConvention` is on, so `.resx`
   resources are named from the dependent source file's namespace — the legacy project
   behaviour the vendor forms rely on (for example `SelectingColumns.Form1.resources`).
5. **Portability.** The one hard-coded output path in the samples
   (`"d:\\1.pdf"` in "Exporting Many Files to Single PDF") now writes
   `ExportManyFiles.pdf` next to the executable.
6. **Headless verification.** Every demo accepts `--smoke`: it opens, clicks its first
   button, lets the report render, and then terminates the process with a status code
   (`0` ok, `2` exception, `3` patch incomplete). This is what `smoke-test.ps1` drives.

No demo logic, form layout, data or report template was changed beyond the points above.

## Build and run

```powershell
# everything: 40 projects + Common + Stimulsoft.Patch
dotnet build samples\Samples.sln

# one demo (net472 example)
samples\net472\Creating Report at Runtime\bin\Debug\net472\Creating_Report_at_Runtime.exe

# one demo (net10 example)
samples\net10\Creating Report at Runtime\bin\Debug\net10.0-windows\Creating_Report_at_Runtime.exe

# licensed-state check: opens the designer's About box and asserts it is not a trial
samples\net472\Blank Report Designer\bin\Debug\net472\Blank_Report_Designer.exe --about
```

Requirements: Windows, .NET 10 SDK with the Desktop runtime, and the .NET Framework 4.7.2
targeting pack (present with Visual Studio / Build Tools).

## Smoke test

```powershell
pwsh -NoProfile -File samples\smoke-test.ps1               # all demos
pwsh -NoProfile -File samples\smoke-test.ps1 -Tree net472  # one tree
```

Each demo is started with `--smoke`, given a timeout, and reports its exit code. A demo
that shows a modal viewer or designer is ended by the harness instead of being closed from
the outside: closing a themed designer programmatically trips disposal bugs in the vendor
code and would report a healthy demo as a crash. Per-demo timeouts for the heavier demos
live in `$timeoutOverrides` in the script.

The smoke log for a run is written to `%TEMP%\smoke-<tree>-<demo>.log` and the summary to
`samples\smoke.log` (git-ignored).

## Known limits

- **Using a Custom Data Adapter** connects to a PostgreSQL server with the vendor's
  placeholder connection string (`127.0.0.1:5432`, `myDataBase`, `myUsername`). Start a
  matching server to exercise it for real; the demo still opens and lays out without one.
- **Designer demos** (Adding a Custom Component, Editing a Report Template, Saving and
  Loading, Changing the Viewer and Designer Theme) need interaction to do real work; the
  smoke test only proves they open and run their first action without throwing.
- **Testing Memory Usage** renders the sample report repeatedly and takes noticeably
  longer than the rest.
- The recreated projects keep the vendor `app.config` files; the Stimulsoft binding
  redirects in them predate 2026.4.4 and are superseded by the redirects MSBuild generates.

## Re-importing the vendor samples

```powershell
git clone https://github.com/stimulsoft/Samples-Reports.NET-for-WinForms.git X:\netdev\_sti_winforms_samples
pwsh -NoProfile -File samples\convert-vendor-samples.ps1 -VendorRoot X:\netdev\_sti_winforms_samples
pwsh -NoProfile -File samples\make-solution.ps1
dotnet build samples\Samples.sln
```

`convert-vendor-samples.ps1` performs every transformation listed above, so re-running it
is the way to pick up vendor changes rather than editing the generated projects by hand.
