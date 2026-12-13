# License enforcement chain — Stimulsoft.Reports.Engine 2026.3.2 (net10.0)

Read-only decompilation analysis of `Stimulsoft.Base.dll` and
`Stimulsoft.Report.dll` documenting how a license verdict travels from
key registration to watermark pixels. Companion to the `sti_licensing`
port (`src/sti_licensing/`), which mirrors the Base-side validation
one-to-one.

> **Status.** The body below was written against **2026.3.2**. It was re-checked against
> **2026.4.4**, the version this repo now pins, and the chain is unchanged in structure:
> the same `StiLicense.SetNewLicenseKey` entry point, the same validators and vendor
> moduli, and the same ~20 gate copies of one expression across 16 export/paint files.
> §3 has since been found to be **live in the WinForms assemblies** (its earlier
> "dormant" verdict held only for the engine-only package). Three details are worth
> adding to the sections below:
>
> - The inline RSA block runs **when the gate's flag is false**, and then overwrites it
>   (`flag = !rsa.VerifyData(...)`). `IsValidOnNetFramework` alone is therefore not
>   sufficient — signature verification has the final say. This is why removal has to
>   intercept RSA verification, not merely the key source.
> - `StiOptions` carries an obfuscated owner check: an owner that, lowercased with
>   `0→o`, `1→l` and spaces removed, contains both `board` and `all` sets
>   `StopBeforePage = 1` and truncates the render.
> - The designer and viewer delete the installed key when the anti-tamper check in §3
>   fires, so a patched process that opens either window reverts to trial state for
>   everything that reads `StiLicense.LicenseKey` afterwards — the About box included.
>
> For the removal verdict, the patch groups and the per-format verification matrix,
> see [`src/harmony_test/HANDOFF.md`](../src/harmony_test/HANDOFF.md).

## 1. Key registration (Stimulsoft.Base)

```
StiLicense.Key = value                       (StiLicense.SetNewLicenseKey)
├─ null/whitespace            → clear full + trial state
├─ "STIT1:" prefix            → StiTrialLicense.SetKey
│    ├─ StiTrialLicenseKey.Parse       (HMAC-SHA256 → AES-256-CBC envelope)
│    ├─ IsValidPeriod                  (dates non-default, start < end,
│    │                                  start ≤ UtcNow+7d)
│    ├─ IsValidSignature               (2048-bit vendor modulus, SHA-256,
│    │                                  GetCheckBytes = typed view minus
│    │                                  Signature)
│    └─ verdict → static state or throw "The trial license key is not valid!"
└─ otherwise (full key)
     ├─ StiLicenseKey.Get              (AES-128-CBC, PasswordDeriveBytes
     │                                  PBKDF1-SHA1×100, DLL-shipped stik)
     ├─ IsValidUserName                (non-blank; MD5(Trim().ToLowerInvariant())
     │                                  not in Maps.data blacklist — 50 hashes)
     ├─ IsValidLicenseKey              (assembly identity gate: host must carry
     │                                  PublicKeyToken=73df5cf8c5255bdd; then
     │                                  RSA PKCS#1v15: 512-byte sig → 4096-bit/
     │                                  SHA-256, 128-byte → 1024-bit/SHA-1,
     │                                  other lengths → reject)
     └─ verdict → static StiLicense.LicenseKey or throw
```

Key auto-discovery (`EnsureEmbeddedLicense`, first access to
`StiLicense.Key`/`LicenseKey`): embedded resource `stimulsoft.key` or
`license.key` in the entry assembly, then in every loaded assembly.
File locations (`StiLicensePath`): `%LocalAppData%/Stimulsoft/stimulsoft.key`
(or `license.key`, skipping read-only copies) and the app base directory;
`info.dat` (first 7 bytes stripped) via `LoadFromInfoDatFile`.

## 2. Heartbeat — server-side seat enforcement (Stimulsoft.Base.StiHeartbeat)

- `StiReport` static initialization calls `StiHeartbeat.TryTrigger()`
  (`Stimulsoft.Report/StiReport.cs:6294`) — once per process
  (`Interlocked`), delayed by a random 20–40 s.
- Sends the license `UserName` plus a machine fingerprint, protected with
  `StiLicenseIdProtection` (PBKDF2-SHA1 10k) inside a gzipped JSON envelope,
  to `https://reports.stimulsoft.com/1/runcommand`
  (`StiLicenseIdConstants.EndpointUrl`).
- The server response can install a lockout: `LockoutDate + 15-day grace`,
  then `HardLockActive` → `StiHeartbeat.IsLocked` (state persisted on disk
  like the trial usage store).
- UserNames starting `offline:` are exempt (`IsOfflineLicense`).

## 3. Runtime anti-tamper (Stimulsoft.Base.Licences.StiLicenseConductor)

- `ValidateHarmonyPatches()` — detects the Harmony patching library and
  flags patched methods whose type/name matches `rsa|crypto|license|
  verify|validate` or `System.Security.Cryptography`.
- `ValidateWrongLicenseKey()` — canary: verifies an intentionally invalid
  RSA signature; a `true` result means `RSA.VerifyData` was neutered.
- Both are throttled to 10 s intervals and only armed while a full
  license is loaded.
- On a hit the caller does not merely show a warning: it **erases the
  installed key** with `StiLicense.SetNewLicenseKey(null, false)`, so every
  later check in the process sees an unlicensed state.

**Who calls it.** The engine-only package (`Stimulsoft.Reports.Engine`, the
net10.0 baseline this doc was first written against) has no call sites — but
that is a property of the package, not of the check. The WinForms front ends
that ship in `Stimulsoft.Reports.Net` run it on first load:

| Assembly | Method | Behaviour |
|---|---|---|
| `Stimulsoft.Report.Design` | `StiDesignerControl.Form_Shown` | designer window: `ValidateHarmonyPatches()` and `ValidateWrongLicenseKey()`, each followed by `SetNewLicenseKey(null, false)` |
| `Stimulsoft.Report.Win` | `This_FirstLoad` (viewer control) | same two calls and key wipe, then starts a 3 s trial timer |

Both also apply a username check before them: `UserName` with `0→o`, `1→l`
and lowercasing, tested against
`StiEncryption.Decrypt("ug8bu0AIVknh", "Stimulsoft")`.

Consequence for a patched process: the key is installed correctly at
startup, then deleted the moment a designer or viewer window appears — which
is why the designer's About box reverts to "Trial Version" while exports
from the same process stay clean (exports never open those windows). Any
removal therefore has to neutralise these two methods, not just the gates in
§4–§6.

### 3.1 Every trial-dependent decision in the two WinForms assemblies

Audited by decompiling `Stimulsoft.Report.Design.dll` and
`Stimulsoft.Report.Win.dll` in full (the other assemblies in
`Stimulsoft.Reports.Net` contain no licensing references at all —
`Stimulsoft.Design.dll` included). Each row is a *decision*, not just UI text,
and names the patch that neutralises it:

| Where | Condition | Effect when it thinks the copy is unlicensed | Neutralised by |
|---|---|---|---|
| `StiDesignerControl.Form_Shown` | `ValidateHarmonyPatches()` / `ValidateWrongLicenseKey()` | key wiped | conductor prefix (group 7) |
| viewer `This_FirstLoad` | same two calls | key wiped, 3 s timer started | conductor prefix (group 7) |
| `StiDesignerControl.TrialTimer_Tick` | `IsLocked \|\| LockoutDate.HasValue` | modal `StiSeatLimitForm` | `IsLocked`→false, `LockoutDate`→null |
| viewer `TrialTimer_Tick` | same | modal `StiSeatLimitForm` | same |
| both `TrialTimer_Tick` | `StiLicenseKey.Get(StiLicense.Key) == null` | modal `StiUsingTrialVersionForm` | key installs and parses |
| both `TrialTimer_Tick` | `StiTrialState.GetPhase() != Silent` | modal `StiUsingTrialVersionForm` | `GetPhase`→`Silent` |
| `StiDesignerControl.RefreshPanelUpdate` | `IsTrial(LicenseKey)` | "trial" banner in the report panel | key has products |
| `…CheckLicenseExpired` (ribbon) | `!IsValidOnAnyPlatform(LicenseKey)` | "Trial Version" warning label | key is valid on any platform |
| `StiAboutForm.This_Load` | `IsTrial(LicenseKey)` | "Trial Version" in About | key has products |
| `…InitTrialDaysLeft` | no `Products` | "days left" menu item | key has products |
| viewer paint (`:3932`) | entitlement + identity + inline RSA | "Trial" overlay on every page | RSA bypass + valid key |

Two of these are *not* covered by the RSA/key patches alone: the
`ValidateHarmonyPatches` wipe (the patch is itself a Harmony patch, so the
check fires by construction) and `LockoutDate`, which survives
`IsLocked == false` and re-opens the seat-limit dialog on a machine that once
saw a lockout. Both are handled now; `Stimulsoft.Report.Web` uses the same
`StiLicenseConductor`, so the conductor patch covers that assembly too.

## 4. Render-time enforcement (Stimulsoft.Report.Engine)

`StiPostProcessProviderV1` / `V2` run when a rendered document is
finalized. On the **first and last page** (`isFirstPage | isLastPage`):

1. `StiLicenseKeyValidator.GetLicenseKey()` + entitlement
   (`IsValidOnNetFramework`, or the designer/dashboard variants in V2).
2. Assembly-identity gate (`PublicKeyToken=73df5cf8c5255bdd`).
3. **Full inline RSA re-verification** of `GetCheckBytes()` against the
   vendor moduli — independent of the static validation state at load time.
4. Unlicensed → inject a `StiImage` badge component: bottom-center,
   200×52 h-inches, `Stretch = true`, `Printable = false`, image bytes from
   `StiExportUtils.GetAdditionalData2(192)` (base64-embedded Stimulsoft
   badge). V2 skips sub-report pages (`Report.Tag == SubReportIdObject`).

## 5. Paint-time enforcement (viewer/designer/print)

`Stimulsoft.Report.Painters/StiPageGdiPainter` — same gate stack
(entitlement variant chosen by context: designer / dashboard / WinForms
viewer / plain runtime, plus identity gate plus inline RSA re-verify).
Unlicensed → diagonal **"Trial"** overlay drawn with
`StiTextDrawing.DrawString`: Arial 150 pt bold, rotated 45°, centered over
the page, `Color.FromArgb(30, 100, 100, 100)` (translucent gray; plain
`LightGray` when printing).

## 6. Export-time enforcement (Stimulsoft.Report.Export)

Every exporter repeats the same gate (entitlement + identity + inline
RSA re-verify) and then renders a format-specific mark:

| Exporter family | Unlicensed rendering |
|---|---|
| `StiMatrix` core (Excel Biff/Xml, Odt, Ods, Rtf, RtfTable) | "Stimulsoft Reports - Trial" banner — Arial 12 bold, centered, red text on white box with black border, rendered into the first export line (`StiMatrix.cs:2880-2893`) |
| PDF (`StiPdfExportService`) | Hand-drawn vector "Stimulsoft" script logo: raw content-stream path ops, 45° rotation (`0.707` matrix), 20-unit stroke, `Color.FromArgb(64, 100, 100, 100)` (`RenderPageFooter`, ~`:7110`) |
| Word, Html, Txt, Xps, Ppt, PowerPoint, Svg | Same gate; per-format watermark rendering at the cited call sites |

**`StiExportUtils.CheckPassive(pages)`** (called by 10 export services:
Pdf, Word, Rtf, Html, Excel, Excel2007, Ods, Odt, Dif, Sylk) is the hard
stop — it **replaces every page** of the export:

- `StiHeartbeat.IsLocked` → red "Your subscription has exceeded the
  developer seat limit."
- else `StiLicense.Key == null && StiTrialState.GetPhase() == Expired`
  → red "Your trial is over!"

Mechanics: all pages are removed; page shells are re-cloned empty and each
gets a full-page `StiText` (red brush, Arial 18 bold, centered,
`ComponentPlacement = "d.DataBand1"`).

## 7. Owner-name render limiter (Stimulsoft.Report/StiOptions.cs:5903)

On page 1 of every rendering, if a full license is loaded the `Owner`
claim is normalized (`0→o`, `1→l`, spaces stripped, lowercased) and tested
for the obfuscated substrings `"board"` (`StiDesignerType.Dashboard` minus
its first four letters) **and** `"all"` (`StiWizardStoredProcRetriveMode.All`).
A match sets `StopBeforePage = 1` — the report renders a single page.
An owner-name blacklist implemented as a puzzle.

## 8. Designer vs runtime entitlement nuance

`IsValidInReportsDesignerOrOnPlatform` / `...DashboardsDesignerOrOnPlatform`
(`StiDesignerAppStatus.IsRunning`) relax the check inside the designers:
any Reports-tier (or Dashboards-tier) entitlement passes while designing,
whereas plain runtime painting/export uses `IsValidOnNetFramework` /
`IsValidOnWebFramework` (HTML web-viewer path). The GDI painter picks the
designer variant when painting from the WinForms viewer or the designer.

## 9. Summary diagram

```
key string
   │ AES+stik / HMAC trial envelope
   ▼
StiLicense state ──► heartbeat (seat lockout, 15-day grace)
   │
   ▼ at render / paint / export (every time, not cached):
entitlement (ExpirationDate > StiVersion.Created 2026-08-11, ident set)
   + assembly PublicKeyToken gate
   + INLINE RSA re-verify vs vendor moduli
   ▼
 unlicensed?                          hard stop?
 ├─ paint:  "Trial" 150pt @45°        CheckPassive (10 exporters):
 ├─ render: badge image (1st/last)      heartbeat lock → seat-limit text
 ├─ matrix: "Stimulsoft Reports -       trial Expired → "Your trial is over!"
 │          Trial" banner                (ALL pages replaced)
 └─ pdf:    vector logo @45°
```

Analysis-only document: nothing here alters assembly behavior. The
`sti_licensing` port mirrors §1; §4–§7 live in Stimulsoft.Report.dll and
are outside its scope.
