namespace Stimulsoft.Patch;

/// <summary>
/// Outcome of <see cref="StiPatcher.Apply"/>.
/// </summary>
/// <remarks>
/// The patch targets are engine-version specific, so callers - especially ones that
/// reference a different Stimulsoft version - should check <see cref="Patched"/> and
/// <see cref="LicensedStateVerified"/> rather than assume success.
/// </remarks>
public sealed class StiPatchResult
{
    internal StiPatchResult(List<string> failures) => Failures = failures;

    /// <summary>Number of RSA verification methods that were redirected.</summary>
    public int RsaMethodsPatched { get; internal set; }

    /// <summary>The engine version actually loaded in this process.</summary>
    public string EngineVersion { get; internal set; } = string.Empty;

    /// <summary>
    /// True when <see cref="EngineVersion"/> matches the version the patch targets were
    /// validated against (<see cref="StiPatcher.VerifiedEngineVersion"/>).
    /// </summary>
    /// <remarks>
    /// A false value does not mean the patch failed - it means the engine is newer (or
    /// older) than the one this library was built and verified against, so run an export
    /// and confirm it carries no watermark before trusting it in production.
    /// </remarks>
    public bool EngineVersionVerified { get; internal set; }

    /// <summary>True when the engine reports a licensed state for every gate input.</summary>
    public bool LicensedStateVerified { get; internal set; }

    /// <summary>Individual patches or checks that failed; empty on success.</summary>
    public IReadOnlyList<string> Failures { get; }

    /// <summary>True when no patch or verification failed.</summary>
    public bool Patched => Failures.Count == 0;

    /// <inheritdoc />
    public override string ToString() =>
        Patched
            ? $"patched ({RsaMethodsPatched} RSA methods, licensed state verified: {LicensedStateVerified})"
            : $"incomplete: {string.Join(", ", Failures)}";
}
