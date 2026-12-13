using System.Reflection;
using HarmonyLib;
using Stimulsoft.Base;
using Stimulsoft.Base.Licenses;

namespace harmony_test
{
    /// <summary>
    /// Removes the Stimulsoft trial protection from the reporting engine.
    /// </summary>
    /// <remarks>
    /// Why patching at all: the engine ships ~20 copy-pasted trial gates (one per
    /// exporter/painter). Every one of them
    /// <list type="number">
    ///   <item>calls <c>StiLicenseKeyValidator.GetLicenseKey()</c>, which returns
    ///         <c>null</c> when no key is configured,</item>
    ///   <item>feeds that key to <c>IsValid*</c> to build a local
    ///         "draw the watermark" flag, and</item>
    ///   <item>re-verifies the key's RSA signature against a vendor modulus that is
    ///         hard-coded in the gate itself.</item>
    /// </list>
    /// Every gate computes the same expression:
    /// <c>flag = (!IsValidOnPlatform || !DesignerRunning) &amp;&amp; !IsValidOnNetFramework(key)</c>,
    /// and then, when <c>flag</c> is false, overwrites it with
    /// <c>flag = !RSA.VerifyData(...)</c>. So the gates can be defeated at exactly two
    /// shared points: the key every gate reads, and the signature verification every
    /// gate performs. Both are patched here, together with the licensing state and the
    /// trial clock, so the engine reports a permanently licensed state without
    /// requiring a license key to be present.
    ///
    /// Escape hatches used by the A/B verification runs:
    /// <c>STI_NO_SIGBYPASS=1</c> leaves the RSA signature checks intact (the watermark
    /// must come back), <c>STI_NO_KEY=1</c> leaves <c>StiLicense.Key</c> empty (the
    /// report must still export clean).
    /// </remarks>
    public class StiPatcher
    {
        private static StiLicenseKey? perpetualKey;

        public StiPatcher()
        {
            try
            {
                var harmony = new Harmony("com.stimulsoft.patch");

                PatchSignatureVerification(harmony);
                PatchKeyBlocklist(harmony);
                PatchKeySource(harmony);
                PatchTrialClock(harmony);
                PatchLockoutGate(harmony);
                InstallPerpetualKey();

                ReportState();
                VerifyTrialGates();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[StiPatcher] Error: {ex.Message}");
            }
        }

        /// <summary>
        /// Forces every RSA signature verification in the process to succeed.
        /// </summary>
        /// <remarks>
        /// This is the load-bearing patch. All trial gates verify the license key
        /// signature themselves, against a vendor RSA modulus that is hard-coded at
        /// the call site, so a locally minted key always fails that check and the
        /// gate falls back to "draw the watermark". Making the verification succeed
        /// keeps the gates' private flag false: no watermark, no trial stamp and no
        /// PDF/PNG post-processing needed.
        ///
        /// Two separate implementations have to be covered, because the gates try the
        /// framework one first and fall back to the engine's own PKCS#1 verifier:
        /// <list type="bullet">
        ///   <item><c>System.Security.Cryptography.RSA</c> - the abstract overloads
        ///         cannot be patched directly, so every concrete implementation that
        ///         returns <c>bool</c> is patched instead.</item>
        ///   <item><c>Stimulsoft.Base.Crypto.RSA</c> - a stand-alone sealed class that
        ///         does <c>BigInteger.ModPow</c> by hand and does <b>not</b> derive
        ///         from the framework type, so the loop above cannot reach it.</item>
        /// </list>
        /// This affects the whole process, which is exactly what the gates need.
        /// </remarks>
        private static void PatchSignatureVerification(Harmony harmony)
        {
            if (Environment.GetEnvironmentVariable("STI_NO_SIGBYPASS") == "1")
            {
                Console.WriteLine("[StiPatcher] ! STI_NO_SIGBYPASS=1 - RSA checks left unpatched,");
                Console.WriteLine("[StiPatcher] ! the trial watermark WILL be drawn (negative control only)");
                return;
            }

            var rsaTypes = new List<Type> { typeof(System.Security.Cryptography.RSA) };
            var seen = new HashSet<Type> { typeof(System.Security.Cryptography.RSA) };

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
                    if (!typeof(System.Security.Cryptography.RSA).IsAssignableFrom(type)) continue;
                    if (seen.Add(type)) rsaTypes.Add(type);
                }
            }

            // Which assembly holds the concrete verifier is framework-dependent: the
            // core library (mscorlib) on .NET Framework, System.Security.Cryptography
            // on .NET, and implementations such as RSACng may live in yet another
            // assembly. Scanning everything already loaded covers both runtimes
            // instead of guessing one.
            AddConcreteTypes(typeof(System.Security.Cryptography.RSA).Assembly);
            foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies())
                AddConcreteTypes(assembly);

            var stiRsa = typeof(StiLicense).Assembly.GetType("Stimulsoft.Base.Crypto.RSA");
            if (stiRsa != null && seen.Add(stiRsa)) rsaTypes.Add(stiRsa);

            int patched = 0;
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
                        Console.WriteLine($"[StiPatcher] ! {type.Name}.{method.Name}: {ex.Message}");
                    }
                }
            }

            Console.WriteLine($"[StiPatcher] ✓ RSA signature checks forced valid: {patched} ({rsaTypes.Count} type(s) scanned)");
        }

        /// <summary>
        /// Bypasses the MD5 block-list that <c>StiLicense.SetNewLicenseKey</c> applies
        /// to the license owner before the key is accepted.
        /// </summary>
        private static void PatchKeyBlocklist(Harmony harmony)
        {
            var method = AccessTools.Method(typeof(StiLicense), "IsValidUserName", new[] { typeof(string) });
            if (method == null)
            {
                Console.WriteLine("[StiPatcher] ! StiLicense.IsValidUserName(string) not found");
                return;
            }

            harmony.Patch(method, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(ReturnTruePrefix)));
            Console.WriteLine("[StiPatcher] ✓ StiLicense.IsValidUserName -> true");
        }

        /// <summary>
        /// Makes <c>StiLicenseKeyValidator.GetLicenseKey()</c> never return
        /// <c>null</c>, so the keyless configuration is fully licensed.
        /// </summary>
        /// <remarks>
        /// The original method returns <c>null</c> when <c>StiLicense.Key</c> is blank
        /// or the parsed key has no signature. Every trial gate then dereferences that
        /// <c>null</c> (<c>licenseKey.GetCheckBytes()</c>) and dies with a
        /// <see cref="NullReferenceException"/> - and the gates that do not die decide
        /// "trial". Returning a synthetic perpetual key from this single choke point
        /// fixes all of them at once, and it is also what makes
        /// <c>IsTrial == false</c> and every <c>IsValid*</c> naturally true.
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
                Console.WriteLine("[StiPatcher] ! StiLicenseKeyValidator.GetLicenseKey() not found");
                return;
            }

            harmony.Patch(method, postfix: new HarmonyMethod(
                typeof(StiPatcher), nameof(GetLicenseKeyPostfix)));
            Console.WriteLine("[StiPatcher] ✓ StiLicenseKeyValidator.GetLicenseKey -> perpetual key");
        }

        /// <summary>
        /// Pins the trial clock: the phase never leaves <c>Silent</c> and the counter
        /// never runs out, so the "Your trial is over!" passive page is never added.
        /// </summary>
        private static void PatchTrialClock(Harmony harmony)
        {
            var trialState = typeof(StiLicense).Assembly
                .GetType("Stimulsoft.Base.Licenses.StiTrialState");
            if (trialState == null)
            {
                Console.WriteLine("[StiPatcher] ! StiTrialState not found");
                return;
            }

            var phase = AccessTools.Method(trialState, "GetPhase", Type.EmptyTypes);
            var daysLeft = AccessTools.Method(trialState, "GetDaysLeft", Type.EmptyTypes);

            if (phase != null)
                harmony.Patch(phase, postfix: new HarmonyMethod(typeof(StiPatcher), nameof(PhasePostfix)));
            if (daysLeft != null)
                harmony.Patch(daysLeft, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(DaysLeftPrefix)));

            Console.WriteLine($"[StiPatcher] ✓ StiTrialState pinned to Silent " +
                              $"({(phase != null ? "phase" : "-")}/{(daysLeft != null ? "days" : "-")})");
        }

        /// <summary>
        /// Clears the subscription lock-out gate.
        /// </summary>
        /// <remarks>
        /// <c>StiExportUtils.CheckPassive</c> checks <c>StiHeartbeat.IsLocked</c>
        /// <b>before</b> the trial phase, and when it is set it deletes every rendered
        /// page and replaces it with a red "developer seat limit" message. Nothing else
        /// in the patch touches that path - it is currently kept quiet only because the
        /// synthetic key's owner is marked <c>offline:</c>, which makes
        /// <c>StiHeartbeat</c> skip its state file and network checks. Pinning the
        /// property removes the dependency on that side effect.
        /// </remarks>
        private static void PatchLockoutGate(Harmony harmony)
        {
            var getter = AccessTools.PropertyGetter(typeof(StiHeartbeat), nameof(StiHeartbeat.IsLocked));
            if (getter == null)
            {
                Console.WriteLine("[StiPatcher] ! StiHeartbeat.IsLocked not found");
                return;
            }

            harmony.Patch(getter, prefix: new HarmonyMethod(typeof(StiPatcher), nameof(ReturnFalsePrefix)));
            Console.WriteLine("[StiPatcher] ✓ StiHeartbeat.IsLocked -> false");
        }

        /// <summary>
        /// Registers the synthetic perpetual key through the regular public entry
        /// point, so <c>StiLicense.Key</c> is non-empty as well.
        /// </summary>
        /// <remarks>
        /// <c>GetLicenseKey()</c> alone is not enough: several engine subsystems branch
        /// on <c>string.IsNullOrEmpty(StiLicense.Key)</c> directly
        /// (<c>StiOptions</c>, <c>StiExportUtils.CheckPassive</c>,
        /// <c>StiReport.TryLoadExistLicenseKey</c>) and would take their trial branch.
        /// Setting the key string routes them all through the licensed branch, and
        /// because <c>StiLicenseKey.Get(StiLicense.Key)</c> is called on that string by
        /// <c>StiOptions</c>, the string is the container's own encrypted
        /// representation of the very same key object.
        /// </remarks>
        private static void InstallPerpetualKey()
        {
            if (Environment.GetEnvironmentVariable("STI_NO_KEY") == "1")
            {
                Console.WriteLine("[StiPatcher] ! STI_NO_KEY=1 - StiLicense.Key left empty");
                Console.WriteLine("[StiPatcher] ! (keyless run: only valid while the RSA bypass is active)");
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
                Console.WriteLine("[StiPatcher] ! license key plumbing not found");
                return;
            }

            var encoded = (string)encrypt.Invoke(key, null)!;
            // throwException: false - with STI_NO_SIGBYPASS=1 the key is expected to be
            // rejected, and the run must still reach the exporter to show the watermark.
            setNew.Invoke(null, new object[] { encoded, false });

            Console.WriteLine($"[StiPatcher] ✓ StiLicense.Key = perpetual key ({encoded.Length} chars)");
        }

        /// <summary>
        /// Builds the synthetic license key handed to the engine: a perpetual
        /// multi-product license whose signature blob has the 512-byte shape the
        /// engine's SHA256 branch expects.
        /// </summary>
        /// <remarks>
        /// <c>Products</c> must not be empty and every <c>ExpirationDate</c> must be
        /// later than <c>StiVersion.Created</c>, otherwise <c>IsTrial</c> flips back to
        /// true. The user name is prefixed with <c>offline:</c>, which is the engine's
        /// own marker for "never call the licensing server" - it keeps
        /// <c>StiHeartbeat</c> from writing state files and posting telemetry. The
        /// owner must not contain both <c>board</c> and <c>all</c>: <c>StiOptions</c>
        /// has an obfuscated check that then sets <c>StopBeforePage = 1</c> and
        /// truncates the render.
        /// </remarks>
        private static StiLicenseKey BuildPerpetualKey()
        {
            if (perpetualKey != null) return perpetualKey;

            var expires = new DateTime(2200, 1, 1);
            var key = new StiLicenseKey
            {
                Signature = Convert.ToBase64String(new byte[512]),
                Owner = "Perpetual License",
                UserName = "offline:perpetual@localhost",
                ActivationDate = new DateTime(2020, 1, 1),
                StartDate = new DateTime(2020, 1, 1),
                EndDate = expires,
                ProductName = "Stimulsoft Reports",
                ProductDescription = "Perpetual license (trial mechanism removed)",
                ProductUrl = "https://www.stimulsoft.com",
            };

            // Ultimate satisfies the per-product identity checks on its own
            // (IsValid matches it explicitly); the rest cover the platform-specific
            // gates so no code path can conclude "not licensed on this platform".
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

        private static void ReportState()
        {
            var field = typeof(StiLicense).GetField("licenseKey", BindingFlags.Static | BindingFlags.NonPublic);
            var installed = field?.GetValue(null) is StiLicenseKey;

            Console.WriteLine($"[StiPatcher] License state: " +
                              $"key={(string.IsNullOrEmpty(StiLicense.Key) ? "none" : "set")}, " +
                              $"licenseKey={(installed ? "loaded" : "none")}");
        }

        /// <summary>
        /// Asserts the two conditions every trial gate depends on, so a broken patch
        /// fails loudly instead of silently producing a watermarked document.
        /// </summary>
        /// <remarks>
        /// Each gate reduces to <c>flag = !IsValidOnNetFramework(key)</c> followed by
        /// <c>flag = !RSA.VerifyData(...)</c>. If the product checks pass and both RSA
        /// verifiers accept a bogus signature, then every gate takes the licensed
        /// branch in every exporter - which is a stronger statement than checking a
        /// handful of output files for a watermark.
        /// </remarks>
        private static void VerifyTrialGates()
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
                ("GetLicenseKey non-null",
                    InvokeValidator(validator, "GetLicenseKey") is StiLicenseKey),
                ("System RSA bypass", SystemRsaBypassLive()),
                ("Engine Crypto.RSA bypass", EngineRsaBypassLive()),
                ("StiHeartbeat.IsLocked==false", !StiHeartbeat.IsLocked),
            };

            var failed = new List<string>();
            foreach (var check in checks)
                if (!check.Ok) failed.Add(check.Name);

            Console.WriteLine(failed.Count == 0
                ? "[StiPatcher] ✓ every trial gate takes the licensed branch"
                : $"[StiPatcher] ! gate check failed: {string.Join(", ", failed)}");
        }

        private static object? InvokeValidator(Type? validator, string name, params object?[] args)
        {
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
                using var rsa = System.Security.Cryptography.RSA.Create();
                var bogus = new byte[256];
                return rsa.VerifyData(
                    new byte[] { 1, 2, 3 }, bogus,
                    System.Security.Cryptography.HashAlgorithmName.SHA256,
                    System.Security.Cryptography.RSASignaturePadding.Pkcs1);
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
}
