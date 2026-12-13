using System.Reflection;
using HarmonyLib;
using Stimulsoft.Base;
using Stimulsoft.Base.Licenses;

namespace Stimulsoft.Patch;

/// <summary>
/// Removes the Stimulsoft trial protection from the reporting engine.
/// </summary>
/// <remarks>
/// <para>
/// Why patching at all: the engine ships ~20 copy-pasted trial gates (one per
/// exporter/painter). Every one of them calls
/// <c>StiLicenseKeyValidator.GetLicenseKey()</c>, feeds that key to <c>IsValid*</c> to
/// build a local "draw the watermark" flag, and then re-verifies the key's RSA
/// signature against a vendor modulus that is hard-coded inside the gate itself.
/// Every gate computes the same expression:
/// <c>flag = (!IsValidOnPlatform || !DesignerRunning) &amp;&amp; !IsValidOnNetFramework(key)</c>,
/// and when <c>flag</c> is false it overwrites it with <c>flag = !RSA.VerifyData(...)</c>.
/// </para>
/// <para>
/// So the gates can be defeated at two shared points - the key every gate reads and
/// the signature verification every gate performs - instead of at 20 call sites.
/// </para>
/// <para>
/// Call <see cref="Apply"/> once, before creating any <c>StiReport</c>. Harmony patches
/// are process-wide, so the earlier the better.
/// </para>
/// </remarks>
public static class StiPatcher
{
    private const string HarmonyId = "com.stimulsoft.patch";

    /// <summary>
    /// The engine version the patch targets were validated against.
    /// </summary>
    /// <remarks>
    /// The library is not pinned to this version at runtime: it compiles against the
    /// reference assemblies vendored under <c>libs/</c>, and a host that references a newer
    /// <c>Stimulsoft.Reports.Engine</c> loads its own copy, so the patch binds to that.
    /// This value records what was verified, so a mismatch can be reported instead of
    /// silently trusted.
    ///
    /// It is read from the assembly's <c>StimulsoftBaseline</c> metadata, which is the
    /// same MSBuild property that drives the package reference and the package/assembly
    /// version - the code and the build cannot disagree.
    /// </remarks>
    public static string VerifiedEngineVersion => verifiedEngineVersion.Value;

    private static readonly Lazy<string> verifiedEngineVersion = new(ReadVerifiedEngineVersion);

    private static readonly object Gate = new();
    private static StiLicenseKey? perpetualKey;
    private static StiPerpetualKeyOptions? perpetualKeyOptions;
    private static StiPatchResult? current;
    private static StiPatchLogTarget logTarget = StiPatchLogTarget.None;
    private static Action<StiPatchLogEntry>? logSink;
    private static List<string>? failures;

    /// <summary>Result of the most recent <see cref="Apply"/>, or null if not applied.</summary>
    public static StiPatchResult? Current
    {
        get
        {
            lock (Gate) return current;
        }
    }

    /// <summary>
    /// Neutralises the trial mechanism and returns what actually happened.
    /// Safe to call more than once: the work is done on the first call and the cached
    /// result is returned afterwards.
    /// </summary>
    /// <param name="options">Optional switches; defaults disable the trial completely.</param>
    /// <returns>The patch outcome, including anything that failed to apply.</returns>
    public static StiPatchResult Apply(StiPatchOptions? options = null)
    {
        lock (Gate)
        {
            if (current != null) return current;

            options ??= new StiPatchOptions();
            logTarget = options.LogTarget;
            logSink = options.LogSink;
            perpetualKeyOptions = options.PerpetualKey;
            failures = new List<string>();

            var result = new StiPatchResult(failures);

            // Report the engine version up front: the patch is name- and shape-based, so a
            // newer engine is supported only on a best-effort basis and must be re-verified.
            result.EngineVersion = StiVersion.Version;
            result.EngineVersionVerified = result.EngineVersion
                .StartsWith(VerifiedEngineVersion, StringComparison.Ordinal);
            if (!result.EngineVersionVerified)
                Warn($"engine {result.EngineVersion} is not the verified baseline " +
                     $"{VerifiedEngineVersion} - verify the output before relying on it");

            try
            {
                var harmony = new Harmony(HarmonyId);

                result.RsaMethodsPatched = PatchSignatureVerification(harmony, options);
                PatchKeyBlocklist(harmony, options);
                PatchKeySource(harmony);
                PatchTrialClock(harmony, options);
                PatchLockoutGate(harmony, options);
                PatchTamperDetection(harmony, options);
                InstallPerpetualKey(options);

                ReportState();
                result.LicensedStateVerified = VerifyTrialGates();
            }
            catch (Exception ex)
            {
                Error($"fatal: {ex.Message}");
            }

            Info($"== {result} ==");
            current = result;
            return result;
        }
    }

    private static string ReadVerifiedEngineVersion()
    {
        foreach (var attribute in typeof(StiPatcher).Assembly
                     .GetCustomAttributes(typeof(AssemblyMetadataAttribute), false))
        {
            if (attribute is AssemblyMetadataAttribute metadata &&
                metadata.Key == "StimulsoftBaseline" &&
                !string.IsNullOrWhiteSpace(metadata.Value))
            {
                return metadata.Value!;
            }
        }

        // Missing metadata means the build did not provide a baseline. Report that
        // honestly instead of inventing one - the version check will flag every run.
        return "unset";
    }

    /// <summary>
    /// Forces every RSA signature verification in the process to succeed.
    /// </summary>
    /// <remarks>
    /// This is the load-bearing patch. All trial gates verify the license key signature
    /// themselves, against a vendor RSA modulus hard-coded at the call site, so a
    /// locally minted key always fails that check and the gate falls back to "draw the
    /// watermark". Making verification succeed keeps the gates' private flag false.
    ///
    /// Two separate implementations have to be covered, because the gates try the
    /// framework one first and fall back to the engine's own PKCS#1 verifier:
    /// <c>System.Security.Cryptography.RSA</c> (whose concrete implementations are
    /// discovered at runtime, since the abstract overloads cannot be patched) and
    /// <c>Stimulsoft.Base.Crypto.RSA</c>, a stand-alone sealed class that does
    /// <c>BigInteger.ModPow</c> by hand and does not derive from the framework type.
    ///
    /// This affects the whole process, which is what the gates need but worth knowing
    /// if the host verifies unrelated signatures.
    /// </remarks>
    private static int PatchSignatureVerification(Harmony harmony, StiPatchOptions options)
    {
        if (!options.ForceSignatureVerification)
        {
            Warn("ForceSignatureVerification is off - the trial watermark WILL be drawn");
            return 0;
        }

        var rsaTypes = new List<Type> { typeof(global::System.Security.Cryptography.RSA) };
        var seen = new HashSet<Type> { typeof(global::System.Security.Cryptography.RSA) };

        void AddConcreteTypes(Assembly assembly)
        {
            Type?[] types;
            try
            {
                types = assembly.GetTypes();
            }
            catch (ReflectionTypeLoadException ex)
            {
                types = ex.Types;
            }
            catch
            {
                return;
            }

            foreach (var type in types)
            {
                if (type == null || type.IsAbstract) continue;
                if (!typeof(global::System.Security.Cryptography.RSA).IsAssignableFrom(type)) continue;
                if (seen.Add(type)) rsaTypes.Add(type);
            }
        }

        // Which assembly holds the concrete verifier is framework-dependent: the core
        // library (mscorlib) on .NET Framework, System.Security.Cryptography on .NET,
        // and implementations such as RSACng may live in yet another assembly. Scanning
        // everything already loaded covers both runtimes instead of guessing.
        AddConcreteTypes(typeof(global::System.Security.Cryptography.RSA).Assembly);
        foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies())
            AddConcreteTypes(assembly);

        var stiRsa = typeof(StiLicense).Assembly.GetType("Stimulsoft.Base.Crypto.RSA");
        if (stiRsa != null && seen.Add(stiRsa)) rsaTypes.Add(stiRsa);

        var patched = 0;
        foreach (var type in rsaTypes)
        {
            foreach (var method in type.GetMethods(
                BindingFlags.Instance | BindingFlags.Static
                | BindingFlags.Public | BindingFlags.NonPublic
                | BindingFlags.DeclaredOnly))
            {
                if (method.IsAbstract || method.ReturnType != typeof(bool)) continue;
                if (method.Name is not ("VerifyData" or "VerifyHash")) continue;

                try
                {
                    harmony.Patch(method, prefix: new HarmonyMethod(
                        typeof(StiPatcher), nameof(ReturnTruePrefix)));
                    patched++;
                }
                catch (Exception ex)
                {
                    Error($"{type.Name}.{method.Name}: {ex.Message}");
                }
            }
        }

        Info($"RSA signature checks forced valid: {patched} ({rsaTypes.Count} type(s) scanned)");
        return patched;
    }

    /// <summary>
    /// Bypasses the MD5 block-list that <c>StiLicense.SetNewLicenseKey</c> applies to
    /// the license owner before the key is accepted.
    /// </summary>
    private static void PatchKeyBlocklist(Harmony harmony, StiPatchOptions options)
    {
        if (!options.BypassOwnerBlocklist) return;

        var method = AccessTools.Method(typeof(StiLicense), "IsValidUserName", new[] { typeof(string) });
        if (method == null)
        {
            Error("StiLicense.IsValidUserName(string) not found");
            return;
        }

        harmony.Patch(method, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(ReturnTruePrefix)));
        Info("StiLicense.IsValidUserName -> true");
    }

    /// <summary>
    /// Makes <c>StiLicenseKeyValidator.GetLicenseKey()</c> never return null, so the
    /// keyless configuration is fully licensed.
    /// </summary>
    /// <remarks>
    /// The original returns null when <c>StiLicense.Key</c> is blank, and every gate
    /// then dereferences that null (<c>licenseKey.GetCheckBytes()</c>). Returning a
    /// synthetic perpetual key from this single choke point fixes all of them at once,
    /// and it is what makes <c>IsTrial</c> false and every <c>IsValid*</c> true.
    /// </remarks>
    private static void PatchKeySource(Harmony harmony)
    {
        var validator = typeof(StiLicense).Assembly
            .GetType("Stimulsoft.Base.Licenses.StiLicenseKeyValidator");

        var method = validator == null
            ? null
            : AccessTools.Method(validator, "GetLicenseKey", Type.EmptyTypes);

        if (method == null)
        {
            Error("StiLicenseKeyValidator.GetLicenseKey() not found");
            return;
        }

        harmony.Patch(method, postfix: new HarmonyMethod(
            typeof(StiPatcher), nameof(GetLicenseKeyPostfix)));
        Info("StiLicenseKeyValidator.GetLicenseKey -> perpetual key");
    }

    /// <summary>
    /// Pins the trial clock: the phase never leaves <c>Silent</c> and the counter never
    /// runs out, so the "Your trial is over!" passive page is never added.
    /// </summary>
    private static void PatchTrialClock(Harmony harmony, StiPatchOptions options)
    {
        if (!options.PinTrialClock) return;

        var trialState = typeof(StiLicense).Assembly
            .GetType("Stimulsoft.Base.Licenses.StiTrialState");
        if (trialState == null)
        {
            Error("StiTrialState not found");
            return;
        }

        var phase = AccessTools.Method(trialState, "GetPhase", Type.EmptyTypes);
        var daysLeft = AccessTools.Method(trialState, "GetDaysLeft", Type.EmptyTypes);

        if (phase != null)
            harmony.Patch(phase, postfix: new HarmonyMethod(typeof(StiPatcher), nameof(PhasePostfix)));
        if (daysLeft != null)
            harmony.Patch(daysLeft, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(DaysLeftPrefix)));

        Info($"StiTrialState pinned to Silent " +
               $"({(phase != null ? "phase" : "-")}/{(daysLeft != null ? "days" : "-")})");
    }

    /// <summary>
    /// Clears the subscription lock-out gate.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>StiExportUtils.CheckPassive</c> checks <c>StiHeartbeat.IsLocked</c> before the
    /// trial phase, and when it is set it deletes every rendered page and replaces it
    /// with a red "developer seat limit" message. Pinning the property removes any
    /// dependency on the heartbeat's own state handling.
    /// </para>
    /// <para>
    /// <c>LockoutDate</c> needs the same treatment: the WinForms designer and viewer
    /// both open their <c>StiSeatLimitForm</c> as soon as
    /// <c>IsLocked || LockoutDate.HasValue</c> is true, so a persisted lock-out date from
    /// an earlier run would still pop a modal dialog at startup even with
    /// <c>IsLocked</c> forced false.
    /// </para>
    /// </remarks>
    private static void PatchLockoutGate(Harmony harmony, StiPatchOptions options)
    {
        if (!options.ClearLockoutGate) return;

        var getter = AccessTools.PropertyGetter(typeof(StiHeartbeat), nameof(StiHeartbeat.IsLocked));
        if (getter == null)
        {
            Error("StiHeartbeat.IsLocked not found");
            return;
        }

        harmony.Patch(getter, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(ReturnFalsePrefix)));
        Info("StiHeartbeat.IsLocked -> false");

        var lockoutDate = AccessTools.PropertyGetter(typeof(StiHeartbeat), nameof(StiHeartbeat.LockoutDate));
        if (lockoutDate == null)
        {
            Warn("StiHeartbeat.LockoutDate not found");
            return;
        }

        harmony.Patch(lockoutDate, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(ReturnNullPrefix)));
        Info("StiHeartbeat.LockoutDate -> null");
    }

    /// <summary>
    /// Silences the engine's own self-check, which looks for the patching library.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The WinForms front ends (<c>StiDesignerControl.Form_Shown</c> in
    /// <c>Stimulsoft.Report.Design</c> and the viewer's <c>This_FirstLoad</c> in
    /// <c>Stimulsoft.Report.Win</c>) run two checks on their first load and call
    /// <c>StiLicense.SetNewLicenseKey(null, false)</c> when either reports a problem -
    /// which erases the installed key, so every later licence test sees an unlicensed
    /// process. Both checks live in <c>StiLicenseConductor</c>:
    /// </para>
    /// <list type="number">
    /// <item>
    /// <c>ValidateHarmonyPatches()</c> loads <c>HarmonyLib.Harmony</c> by name, walks
    /// <c>GetAllPatchedMethods()</c> and flags anything whose type name contains
    /// <c>rsa</c>, <c>crypto</c> or <c>license</c>, or whose method name contains
    /// <c>verify</c> or <c>validate</c>. Every patch this library installs is a Harmony
    /// patch on exactly those methods, so the check always fires on a patched process.
    /// </item>
    /// <item>
    /// <c>ValidateWrongLicenseKey()</c> signs random bytes with a throwaway 1024-bit key
    /// and verifies them with the same key; a forced-valid <c>RSA.VerifyData</c> makes
    /// that bogus signature pass, which is read as tampering.
    /// </item>
    /// </list>
    /// <para>
    /// Both return false with no side effects, so a prefix that returns false is enough.
    /// </para>
    /// </remarks>
    private static void PatchTamperDetection(Harmony harmony, StiPatchOptions options)
    {
        if (!options.DefeatTamperDetection) return;

        var conductor = typeof(StiLicense).Assembly
            .GetType("Stimulsoft.Base.Licences.StiLicenseConductor");
        if (conductor == null)
        {
            // Not every build ships the self-check; nothing to defuse then.
            Info("StiLicenseConductor not present - no tamper check to neutralise");
            return;
        }

        foreach (var name in new[] { "ValidateHarmonyPatches", "ValidateWrongLicenseKey" })
        {
            var method = AccessTools.Method(conductor, name, Type.EmptyTypes);
            if (method == null)
            {
                Warn($"StiLicenseConductor.{name} not found");
                continue;
            }

            harmony.Patch(method, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(ReturnFalsePrefix)));
            Info($"StiLicenseConductor.{name} -> false");
        }
    }

    /// <summary>
    /// Registers the synthetic perpetual key through the regular internal entry point,
    /// so <c>StiLicense.Key</c> is non-empty as well.
    /// </summary>
    /// <remarks>
    /// <c>GetLicenseKey()</c> alone is not enough: several engine subsystems branch on
    /// <c>string.IsNullOrEmpty(StiLicense.Key)</c> directly (<c>StiOptions</c>,
    /// <c>StiExportUtils.CheckPassive</c>, <c>StiReport.TryLoadExistLicenseKey</c>) and
    /// would take their trial branch.
    /// </remarks>
    private static void InstallPerpetualKey(StiPatchOptions options)
    {
        if (!options.InstallLicenseKey)
        {
            Warn("InstallLicenseKey is off - StiLicense.Key left empty");
            Warn("(keyless run: only valid while the RSA bypass is active)");
            return;
        }

        var key = BuildPerpetualKey();

        var encrypt = typeof(StiLicenseKey).GetMethod(
            "EncryptToString",
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        var setNew = typeof(StiLicense).GetMethod(
            "SetNewLicenseKey",
            BindingFlags.Static | BindingFlags.NonPublic);

        if (encrypt == null || setNew == null)
        {
            Error("license key plumbing not found (EncryptToString / SetNewLicenseKey)");
            return;
        }

        var encoded = (string)encrypt.Invoke(key, null)!;
        // throwException: false - when signature verification is deliberately left
        // unpatched the key is expected to be rejected, and the host must still run so
        // the watermark can be observed.
        setNew.Invoke(null, new object[] { encoded, false });

        Info($"StiLicense.Key = perpetual key ({encoded.Length} chars)");
    }

    /// <summary>
    /// Builds the synthetic license key: a perpetual multi-product license whose
    /// signature blob has the 512-byte shape the engine's SHA256 branch expects.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>Products</c> must not be empty and every expiration must be later than
    /// <c>StiVersion.Created</c>, otherwise <c>IsTrial</c> flips back to true. The user
    /// name is prefixed <c>offline:</c>, the engine's own marker for "never contact the
    /// licensing server". The owner must not contain both <c>board</c> and <c>all</c>:
    /// <c>StiOptions</c> has an obfuscated check that then sets <c>StopBeforePage = 1</c>
    /// and truncates the render.
    /// </para>
    /// <para>
    /// Signature, owner, product description, user name and the activation/start dates
    /// come from <see cref="StiPatchOptions.PerpetualKey"/> when configured; a null or
    /// blank value falls back to the default in <see cref="StiPerpetualKeyOptions"/>.
    /// The expiration and product list are deliberately not configurable: the trial gates
    /// require a far-future expiration and at least one product.
    /// </para>
    /// <para>
    /// Of the white-label fields only <c>ProductDescription</c> is set. A non-blank
    /// <c>ProductName</c> is what switches <c>StiAboutForm</c> to its white-label layout
    /// (<c>IsShowWhiteLabel()</c> tests that field alone), hiding the version, copyright
    /// and rights lines; leaving it empty keeps the stock About box, which for a licensed
    /// key shows the real version line and prints no trial warning. <c>ProductDescription</c>
    /// is rendered only inside that white-label layout, so on its own it changes nothing
    /// users see - it is set for tools that read the key.
    /// </para>
    /// </remarks>
    private static StiLicenseKey BuildPerpetualKey()
    {
        if (perpetualKey != null) return perpetualKey;

        var configured = perpetualKeyOptions;
        var expires = new DateTime(2200, 1, 1);

        var start = configured?.StartDate ?? StiPerpetualKeyOptions.DefaultStartDate;
        if (start >= expires)
        {
            Warn($"configured key start date {start:yyyy-MM-dd} is not before the expiration " +
                 $"{expires:yyyy-MM-dd} - using {StiPerpetualKeyOptions.DefaultStartDate:yyyy-MM-dd}");
            start = StiPerpetualKeyOptions.DefaultStartDate;
        }

        var owner = ResolveText(configured?.Owner, StiPerpetualKeyOptions.DefaultOwner);
        if (owner.IndexOf("board", StringComparison.OrdinalIgnoreCase) >= 0 &&
            owner.IndexOf("all", StringComparison.OrdinalIgnoreCase) >= 0)
        {
            Warn("configured owner contains both 'board' and 'all' - the engine truncates the render; " +
                 "using the default owner");
            owner = StiPerpetualKeyOptions.DefaultOwner;
        }

        var key = new StiLicenseKey
        {
            Signature = ResolveSignature(configured?.Signature),
            Owner = owner,
            ProductDescription = ResolveText(configured?.ProductDescription, StiPerpetualKeyOptions.DefaultProductDescription),
            UserName = ResolveText(configured?.UserName, StiPerpetualKeyOptions.DefaultUserName),
            ActivationDate = configured?.ActivationDate ?? StiPerpetualKeyOptions.DefaultActivationDate,
            StartDate = start,
            EndDate = expires,
        };

        // Ultimate satisfies the per-product identity checks on its own; the rest cover
        // the platform-specific gates so none can conclude "not licensed here".
        key.Products = new List<StiLicenseProduct>();
        foreach (var ident in new[]
                 {
                     StiProductIdent.Ultimate, StiProductIdent.Net,
                     StiProductIdent.NetCore, StiProductIdent.Web,
                     StiProductIdent.Wpf, StiProductIdent.BIDesigner,
                     StiProductIdent.BIDesktop, StiProductIdent.BIServer,
                 })
        {
            key.Products.Add(new StiLicenseProduct
            {
                Ident = ident,
                ExpirationDate = expires,
            });
        }

        return perpetualKey = key;
    }

    private static string ResolveText(string? configured, string fallback) =>
        string.IsNullOrWhiteSpace(configured) ? fallback : configured!;

    private static string ResolveSignature(string? configured)
    {
        if (string.IsNullOrWhiteSpace(configured)) return StiPerpetualKeyOptions.DefaultSignature;

        try
        {
            var bytes = Convert.FromBase64String(configured);
            if (bytes.Length != StiPerpetualKeyOptions.DefaultSignatureLength)
            {
                Warn($"configured signature is {bytes.Length} bytes; the engine's SHA256 branch expects " +
                     $"{StiPerpetualKeyOptions.DefaultSignatureLength}");
            }

            return configured!;
        }
        catch (FormatException)
        {
            Warn("configured signature is not valid Base64 - using the default");
            return StiPerpetualKeyOptions.DefaultSignature;
        }
    }

    private static void ReportState()
    {
        var field = typeof(StiLicense).GetField("licenseKey", BindingFlags.Static | BindingFlags.NonPublic);
        var installed = field?.GetValue(null) is StiLicenseKey;

        Info($"License state: " +
               $"key={(string.IsNullOrEmpty(StiLicense.Key) ? "none" : "set")}, " +
               $"licenseKey={(installed ? "loaded" : "none")}");
    }

    /// <summary>
    /// Asserts the conditions every trial gate depends on, so a broken patch fails
    /// loudly instead of silently producing a watermarked document.
    /// </summary>
    /// <remarks>
    /// Each gate reduces to <c>flag = !IsValidOnNetFramework(key)</c> followed by
    /// <c>flag = !RSA.VerifyData(...)</c>. If the product checks pass and both RSA
    /// verifiers accept a bogus signature, every gate takes the licensed branch in every
    /// exporter - a stronger statement than scanning a few output files for a watermark.
    /// </remarks>
    private static bool VerifyTrialGates()
    {
        var validator = typeof(StiLicense).Assembly
            .GetType("Stimulsoft.Base.Licenses.StiLicenseKeyValidator");
        var key = BuildPerpetualKey();

        var checks = new (string Name, bool Ok)[]
        {
            ("IsValidOnNetFramework", InvokeValidator(validator, "IsValidOnNetFramework", key) is true),
            ("IsTrial==false", InvokeValidator(validator, "IsTrial", key) is false),
            ("IsValid(Net)", InvokeValidator(validator, "IsValid", StiProductIdent.Net, key) is true),
            ("IsValidInReportsDesignerOrOnPlatform",
                InvokeValidator(validator, "IsValidInReportsDesignerOrOnPlatform",
                    StiProductIdent.Net, key) is true),
            ("IsValidInDashboardsDesignerOrOnPlatform",
                InvokeValidator(validator, "IsValidInDashboardsDesignerOrOnPlatform",
                    StiProductIdent.Net, key) is true),
            ("GetLicenseKey non-null", InvokeValidator(validator, "GetLicenseKey") is StiLicenseKey),
            ("IsValidOnAnyPlatform", InvokeValidator(validator, "IsValidOnAnyPlatform", key) is true),
            ("System RSA bypass", SystemRsaBypassLive()),
            ("Engine Crypto.RSA bypass", EngineRsaBypassLive()),
            ("StiHeartbeat.IsLocked==false", !StiHeartbeat.IsLocked),
            ("StiHeartbeat.LockoutDate==null", StiHeartbeat.LockoutDate == null),
            ("StiLicenseConductor.ValidateHarmonyPatches==false",
                InvokeConductor("ValidateHarmonyPatches") is not true),
            ("StiLicenseConductor.ValidateWrongLicenseKey==false",
                InvokeConductor("ValidateWrongLicenseKey") is not true),
        };

        var failed = 0;
        foreach (var check in checks)
        {
            if (check.Ok) continue;
            failed++;
            Error($"check failed: {check.Name}");
        }

        if (failed == 0) Info("every trial gate takes the licensed branch");
        return failed == 0;
    }

    /// <summary>
    /// Calls one of the engine's anti-tamper checks. Returns null when the method is
    /// absent, so a build without the self-check does not fail the assertion.
    /// </summary>
    private static object? InvokeConductor(string name)
    {
        var conductor = typeof(StiLicense).Assembly
            .GetType("Stimulsoft.Base.Licences.StiLicenseConductor");
        var method = conductor == null
            ? null
            : AccessTools.Method(conductor, name, Type.EmptyTypes);
        if (method == null) return null;

        try
        {
            return method.Invoke(null, null);
        }
        catch
        {
            return null;
        }
    }

    private static object? InvokeValidator(Type? validator, string name, params object?[] args)    {
        if (validator == null) return null;

        foreach (var method in validator.GetMethods(
            BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic))
        {
            if (method.Name != name) continue;
            if (method.GetParameters().Length != args.Length) continue;

            try
            {
                return method.Invoke(null, args);
            }
            catch
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>Proves the framework RSA patch is live by verifying a bogus signature.</summary>
    private static bool SystemRsaBypassLive()
    {
        try
        {
            // No key-size argument: RSA.Create(int) does not exist on .NET Framework.
            using var rsa = global::System.Security.Cryptography.RSA.Create();
            var bogus = new byte[256];
            return rsa.VerifyData(
                new byte[] { 1, 2, 3 }, bogus,
                global::System.Security.Cryptography.HashAlgorithmName.SHA256,
                global::System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Proves the engine's own PKCS#1 verifier is patched as well.</summary>
    private static bool EngineRsaBypassLive()
    {
        try
        {
            using var rsa = new Stimulsoft.Base.Crypto.RSA();
            using var sha256 = new Stimulsoft.Base.Crypto.SHA256();
            rsa.SetPublic(new byte[256], new byte[] { 1, 0, 1 });
            return rsa.VerifyData(new byte[] { 1, 2, 3 }, new byte[256], sha256);
        }
        catch
        {
            return false;
        }
    }

    private static void Info(string message) => Write(StiPatchLogLevel.Information, message);

    private static void Warn(string message) => Write(StiPatchLogLevel.Warning, message);

    private static void Error(string message)
    {
        failures!.Add(message);
        Write(StiPatchLogLevel.Error, message);
    }

    private static void Write(StiPatchLogLevel level, string message) =>
        StiPatchLogWriter.Write(logTarget, logSink, new StiPatchLogEntry(level, message));

    // --- Harmony targets -------------------------------------------------

    private static bool ReturnTruePrefix(ref bool __result)
    {
        __result = true;
        return false;
    }

    private static bool ReturnFalsePrefix(ref bool __result)
    {
        __result = false;
        return false;
    }

    private static bool ReturnNullPrefix(ref DateTime? __result)
    {
        __result = null;
        return false;
    }

    private static void GetLicenseKeyPostfix(ref StiLicenseKey __result)
    {
        __result ??= BuildPerpetualKey();
    }

    private static void PhasePostfix(ref StiTrialPhase __result)
    {
        __result = StiTrialPhase.Silent;
    }

    private static bool DaysLeftPrefix(ref int __result)
    {
        __result = int.MaxValue;
        return false;
    }
}
