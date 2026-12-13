namespace Stimulsoft.Patch;

/// <summary>
/// Controls what <see cref="StiPatcher.Apply"/> neutralises.
/// </summary>
/// <remarks>
/// Every switch defaults to the behaviour you want in production: the trial
/// mechanism is disabled completely. The switches exist so the A/B controls can
/// re-enable one part of it and prove the patch is what suppresses the watermark.
/// </remarks>
public sealed class StiPatchOptions
{
    /// <summary>
    /// When true (default), every RSA signature verification in the process is forced
    /// to succeed. Turning this off re-enables the engine's own signature checks, which
    /// brings the trial watermark back - useful only as a negative control.
    /// </summary>
    public bool ForceSignatureVerification { get; set; } = true;

    /// <summary>
    /// When true (default), a synthetic perpetual license key is registered through
    /// <c>StiLicense</c>, so subsystems that test "is a key configured?" take the
    /// licensed path. Turning this off leaves <c>StiLicense.Key</c> untouched.
    /// </summary>
    public bool InstallLicenseKey { get; set; } = true;

    /// <summary>Bypass the owner block-list that <c>SetNewLicenseKey</c> applies.</summary>
    public bool BypassOwnerBlocklist { get; set; } = true;

    /// <summary>Pin the trial clock so the "your trial is over" page is never added.</summary>
    public bool PinTrialClock { get; set; } = true;

    /// <summary>Clear the subscription lock-out which otherwise replaces every page.</summary>
    public bool ClearLockoutGate { get; set; } = true;

    /// <summary>
    /// When true (default), the engine's self-check is neutralised: it looks for the
    /// Harmony patch library, treats any patched <c>RSA</c>/<c>crypto</c>/<c>license</c>
    /// method as tampering, and - from the WinForms designer and viewer - deletes the
    /// installed license key when it finds one.
    /// </summary>
    /// <remarks>
    /// Leaving this off is only sensible as a negative control: the patch itself is a
    /// Harmony patch, so the first designer or viewer window erases the key and the About
    /// dialog falls back to "Trial Version".
    /// </remarks>
    public bool DefeatTamperDetection { get; set; } = true;

    /// <summary>
    /// Where diagnostics go. Defaults to <see cref="StiPatchLogTarget.None"/>, because a
    /// library should not write to a host's terminal - console apps opt into
    /// <see cref="StiPatchLogTarget.Console"/>, web and desktop apps usually into
    /// <see cref="StiPatchLogTarget.Trace"/> or their own logger through
    /// <see cref="StiPatchLogTarget.Sink"/>.
    /// </summary>
    public StiPatchLogTarget LogTarget { get; set; } = StiPatchLogTarget.None;

    /// <summary>
    /// Receives structured entries when <see cref="LogTarget"/> is
    /// <see cref="StiPatchLogTarget.Sink"/>. Adapters for <c>ILogger</c>, NLog, Serilog
    /// and friends are a one-line lambda over <see cref="StiPatchLogEntry.Level"/> and
    /// <see cref="StiPatchLogEntry.Message"/>.
    /// </summary>
    public Action<StiPatchLogEntry>? LogSink { get; set; }

    /// <summary>
    /// Overrides for the synthetic perpetual key: signature, owner, product description,
    /// user name and the two dates. Every field is optional and falls back to the value
    /// the patcher has always used, so this is only needed when a host wants a different
    /// owner name (or reproducible dates) in the About dialog and key readers.
    /// </summary>
    public StiPerpetualKeyOptions? PerpetualKey { get; set; }

    /// <summary>
    /// Maps the two documented escape-hatch environment variables onto options:
    /// <c>STI_NO_SIGBYPASS=1</c> disables <see cref="ForceSignatureVerification"/> and
    /// <c>STI_NO_KEY=1</c> disables <see cref="InstallLicenseKey"/>.
    /// </summary>
    /// <remarks>
    /// The synthetic key is also configurable from the environment
    /// (<c>STI_LICENSE_OWNER</c>, <c>STI_LICENSE_DESCRIPTION</c>, <c>STI_LICENSE_USER</c>,
    /// <c>STI_LICENSE_SIGNATURE</c>, <c>STI_LICENSE_ACTIVATION</c>,
    /// <c>STI_LICENSE_START</c>); see <see cref="StiPerpetualKeyOptions.FromEnvironment"/>.
    /// </remarks>
    /// <param name="logTarget">Where to send diagnostics; silent by default.</param>
    /// <param name="sink">Custom sink, used when <paramref name="logTarget"/> is Sink.</param>
    public static StiPatchOptions FromEnvironment(
        StiPatchLogTarget logTarget = StiPatchLogTarget.None,
        Action<StiPatchLogEntry>? sink = null) => new()
    {
        LogTarget = logTarget,
        LogSink = sink,
        ForceSignatureVerification = Environment.GetEnvironmentVariable("STI_NO_SIGBYPASS") != "1",
        InstallLicenseKey = Environment.GetEnvironmentVariable("STI_NO_KEY") != "1",
        PerpetualKey = StiPerpetualKeyOptions.FromEnvironment(),
    };
}
