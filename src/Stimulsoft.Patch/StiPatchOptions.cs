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
    /// Receives human-readable progress. Null (default) keeps the library silent, which
    /// is what a library should do; pass <c>Console.WriteLine</c> for a console host.
    /// </summary>
    public Action<string>? Log { get; set; }

    /// <summary>
    /// Maps the two documented escape-hatch environment variables onto options:
    /// <c>STI_NO_SIGBYPASS=1</c> disables <see cref="ForceSignatureVerification"/> and
    /// <c>STI_NO_KEY=1</c> disables <see cref="InstallLicenseKey"/>.
    /// </summary>
    public static StiPatchOptions FromEnvironment(Action<string>? log = null) => new()
    {
        Log = log,
        ForceSignatureVerification = Environment.GetEnvironmentVariable("STI_NO_SIGBYPASS") != "1",
        InstallLicenseKey = Environment.GetEnvironmentVariable("STI_NO_KEY") != "1",
    };
}
