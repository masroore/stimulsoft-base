# sti_licensing

Byte-faithful Python recreation of the Stimulsoft.Base licensing system
(`Stimulsoft.Reports.Engine 2026.3.2`, `net10.0` build), built for analysis
and differential testing. The .NET assembly is the source of truth: every
module mirrors a decompiled engine type, and the differential harness
proves behavioral (and byte-level) equivalence against the real DLL.

> **Version note.** The port was written and differentially validated against
> `2026.3.2`. This repository now pins `2026.4.4`; the mirrored types
> (`StiLicense`, `StiLicenseKey`, the validators, `StiTrialState`) and the
> vendor moduli are unchanged there, but the differential harness has **not**
> been re-run against `2026.4.4` here, so treat byte-level equivalence as
> unverified for that version. Run it yourself with
> `PYTHONPATH=src python -m sti_licensing.diff` (needs `cryptography`).

## Layout

| Module | Mirrors |
|---|---|
| `jsonnet.py` | `StiJsonHelper` + the bundled Json.NET writer/reader (Indented/CRLF, MicrosoftDateFormat with `\/` escaping, `NullValueHandling.Ignore`, StringEnumConverter) |
| `crypto.py` | `StiCryptHelper` (AES-128-CBC, zero IV, `PasswordDeriveBytes` PBKDF1-SHA1×100) and the `StiTrialLicenseKey` envelope (versioned blob, PBKDF2-SHA256 100k, AES-256-CBC, HMAC-SHA256 AAD) |
| `models.py` | `StiLicenseKey` / `StiLicenseProduct` / `StiTrialLicenseKey` — the 14-member typed view, `GetCheckBytes` clone-and-strip normalization, .NET default-on-missing population |
| `validators.py` | `StiLicense.IsValidLicenseKey` (vendor RSA moduli, PKCS#1v15 SHA-256/SHA-1 by signature length), `IsValidUserName`, `StiLicenseKeyValidator.*`, `StiTrialLicenseValidator`, `StiTrialState` phase clock |
| `license.py` | `StiLicense.SetNewLicenseKey` / `StiTrialLicense.SetKey` state machines |
| `creator.py` | license *creator*: local RSA anchors (`full` 4096/SHA-256, `legacy` 1024/SHA-1, `trial` 2048/SHA-256) and minting/verification of locally-signed keys |
| `products.py` | `StiProductIdent`, `StiPlanIdent`, `StiVersion.Created` (2026-08-11), the per-platform `Is*Available` ident sets |
| `blacklist.py` | `StiLicense.LoadMapHashes` (Maps.data MD5 blacklist extraction from the DLL) |
| `id_protection.py` | `StiLicenseIdProtection` (PBKDF2-SHA1 10k, sequential key derivation, HMAC-then-AES blobs) |
| `trial_usage_store.py` | `StiTrialUsageStore` (no-key trial clock, injectable paths) |
| `diff.py` | differential harness driving the .NET runner |

## Usage

```bash
pip install -e .                       # or: export PYTHONPATH=src

# analyze a key like the engine would
python -m sti_licensing <keyfile | keystring> [--dll Stimulsoft.Base.dll]

# differential test against the real assembly
dotnet build src/sti_diff_runner/StiDiffRunner.csproj   # once
PYTHONPATH=src python -m sti_licensing.diff             # 67 vectors

# creator: mint keys signed by local RSA anchors
PYTHONPATH=src python -m sti_licensing.creator init [--legacy]   # anchors in ./sti_anchors/
PYTHONPATH=src python -m sti_licensing.creator make --owner "ACME" --user dev@acme.test \
                                    --products Net Ultimate --days 365 [--legacy]
PYTHONPATH=src python -m sti_licensing.creator make-trial --user t@acme.test --days 30
PYTHONPATH=src python -m sti_licensing.creator verify KEY [--dll Stimulsoft.Base.dll]
PYTHONPATH=src python -m sti_licensing.creator show KEY
```

`python -m sti_licensing` prints parsed claims, the canonical
re-serialization digest, check-bytes digest, signature status, UserName
gate, entitlement and trial phase. `--dll` additionally loads the
Maps.data blacklist from the assembly.

The creator signs with its own generated anchors (PEMs under
`--anchors DIR`, default `./sti_anchors/`), mirroring the engine's
signature-length profiles: 512-byte → 4096-bit/SHA-256, 128-byte →
1024-bit/SHA-1 (legacy), 256-byte → 2048-bit/SHA-256 (trial). Minted keys
are canonical to the last byte — the real assembly parses them and its
`SaveToString`/`GetCheckBytes` are byte-identical to the port's — but the
engine's RSA check against the vendor moduli fails by design. `verify`
reports both verdicts side by side.

## Differential harness

`src/sti_diff_runner` is a .NET host that calls the genuine
`Stimulsoft.Base.dll` (public APIs directly, internal validators via
reflection) over a line-based JSON protocol. `python -m sti_licensing.diff`
builds a corpus — canonical keys, non-canonical raw JSON, tampered and
malformed containers, trial phases, offset dates, control characters —
runs it through both implementations and compares:

- parse outcomes, `SaveToString` **byte-for-byte**, `GetCheckBytes`
  **byte-for-byte**,
- signature / username / entitlement / period / phase / days-left verdicts,
- container crypto in both directions, RSA verification parity
  (python-signed, .NET-verified), `StiLicenseIdProtection` round-trips.

Current status: **67/67 vectors match**, including the subtle engine
behaviors the harness surfaced: enums serialize as names; missing
`ActivationDate` populates the `0001-01-01` CLR default (not the
constructor's `DateTime.Today`); negative-epoch Microsoft dates are still
`\/`-escaped; dates parsed with an offset are re-emitted with the writer
machine's local offset; a null Signature makes `GetSignatureBytes` throw.

## Scope notes

- The vendor RSA moduli are public verification keys hardcoded in the
  assembly; they can verify but never mint vendor-accepted keys. Keys
  signed by any other anchor (including test anchors) fail the engine's
  signature check by design.
- `StiLicense.IsValidLicenseKey` also gates on the host assembly carrying
  `PublicKeyToken=73df5cf8c5255bdd`; that is an environmental property of
  the .NET host, not of a key (`validators.EXPECTED_PUBLIC_KEY_TOKEN`).
- The usage-store port never touches the real engine file locations unless
  explicitly given those paths; the differential runner never invokes the
  usage store or any network endpoint.
