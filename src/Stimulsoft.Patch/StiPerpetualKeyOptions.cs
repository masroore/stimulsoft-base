using System.Globalization;

namespace Stimulsoft.Patch;

/// <summary>
/// Overrides for the synthetic perpetual key that <see cref="StiPatcher"/> installs.
/// </summary>
/// <remarks>
/// <para>
/// Every property is optional: a <see langword="null"/> or blank value keeps the built-in
/// default, so a host can change only the fields it cares about (the owner name, say)
/// without having to restate the rest of the key.
/// </para>
/// <para>
/// The signature, the expiration date and the product list are not exposed: the engine's
/// trial gates need a 512-byte signature blob, an expiration past
/// <c>StiVersion.Created</c> and at least one product, so those stay under the patcher's
/// control.
/// </para>
/// </remarks>
public sealed class StiPerpetualKeyOptions
{
    /// <summary>Default license owner. Must not contain both "board" and "all".</summary>
    public const string DefaultOwner = "Perpetual License";

    /// <summary>Default product description carried by the key.</summary>
    public const string DefaultProductDescription = "Perpetual license";

    /// <summary>
    /// Default user name. The <c>offline:</c> prefix is the engine's own marker for
    /// "never contact the licensing server".
    /// </summary>
    public const string DefaultUserName = "offline:perpetual@localhost";

    /// <summary>Length of the default signature blob, in bytes.</summary>
    public const int DefaultSignatureLength = 512;

    /// <summary>Default activation date.</summary>
    public static readonly DateTime DefaultActivationDate = new DateTime(2020, 1, 1);

    /// <summary>Default start date.</summary>
    public static readonly DateTime DefaultStartDate = new DateTime(2020, 1, 1);

    /// <summary>
    /// Default signature: <see cref="DefaultSignatureLength"/> zero bytes, Base64-encoded.
    /// The length is what the engine's SHA256 branch expects; the bytes are never
    /// meaningful, because signature verification is what the patch forces to succeed.
    /// </summary>
    public static string DefaultSignature => Convert.ToBase64String(new byte[DefaultSignatureLength]);

    /// <summary>Base64 signature blob; <see langword="null"/> or blank keeps the default.</summary>
    /// <remarks>
    /// A non-default blob must still be valid Base64. An invalid value is reported and the
    /// default is used instead, so a typo cannot stop the host from starting.
    /// </remarks>
    public string? Signature { get; set; }

    /// <summary>License owner; <see langword="null"/> or blank keeps the default.</summary>
    public string? Owner { get; set; }

    /// <summary>Product description; <see langword="null"/> or blank keeps the default.</summary>
    public string? ProductDescription { get; set; }

    /// <summary>User name; <see langword="null"/> or blank keeps the default.</summary>
    public string? UserName { get; set; }

    /// <summary>Activation date; <see langword="null"/> keeps the default.</summary>
    public DateTime? ActivationDate { get; set; }

    /// <summary>
    /// Start date; <see langword="null"/> keeps the default. A value on or after the
    /// engine-required expiration date (2200-01-01) is reported and replaced by the
    /// default, because the key would otherwise describe an already-expired license.
    /// </summary>
    public DateTime? StartDate { get; set; }

    /// <summary>
    /// Reads overrides from environment variables: <c>STI_LICENSE_SIGNATURE</c>,
    /// <c>STI_LICENSE_OWNER</c>, <c>STI_LICENSE_DESCRIPTION</c>,
    /// <c>STI_LICENSE_USER</c>, <c>STI_LICENSE_ACTIVATION</c> and
    /// <c>STI_LICENSE_START</c>. Missing or blank variables leave the matching property
    /// unset, so it keeps its default; dates use invariant culture (ISO 8601 works).
    /// </summary>
    public static StiPerpetualKeyOptions FromEnvironment() => new StiPerpetualKeyOptions
    {
        Signature = Read("STI_LICENSE_SIGNATURE"),
        Owner = Read("STI_LICENSE_OWNER"),
        ProductDescription = Read("STI_LICENSE_DESCRIPTION"),
        UserName = Read("STI_LICENSE_USER"),
        ActivationDate = ReadDate("STI_LICENSE_ACTIVATION"),
        StartDate = ReadDate("STI_LICENSE_START"),
    };

    private static string? Read(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    private static DateTime? ReadDate(string name)
    {
        var value = Read(name);
        return DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed)
            ? parsed
            : null;
    }
}
