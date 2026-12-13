using System.Diagnostics;

namespace Stimulsoft.Patch;

/// <summary>Severity of a <see cref="StiPatchLogEntry"/>.</summary>
public enum StiPatchLogLevel
{
    /// <summary>Diagnostic detail, not emitted by the patcher today.</summary>
    Debug,

    /// <summary>A patch or check succeeded.</summary>
    Information,

    /// <summary>The patch ran in a degraded or negative-control configuration.</summary>
    Warning,

    /// <summary>A patch or check failed.</summary>
    Error,
}

/// <summary>Where <see cref="StiPatcher"/> sends its diagnostics.</summary>
/// <remarks>
/// A library must not decide this. Console hosts want the terminal, web and desktop
/// hosts usually want <c>Trace</c> (or their own logger via <see cref="Sink"/>), and
/// production builds often want nothing at all - the default.
/// </remarks>
public enum StiPatchLogTarget
{
    /// <summary>Silent. The default.</summary>
    None,

    /// <summary>Write to the standard output stream.</summary>
    Console,

    /// <summary>
    /// Write to <see cref="Trace"/>, so the host's existing listeners (log files,
    /// debugger, EventLog, ASP.NET trace) collect the messages.
    /// </summary>
    Trace,

    /// <summary>Forward to <see cref="StiPatchOptions.LogSink"/>.</summary>
    Sink,
}

/// <summary>One diagnostic message produced while applying the patch.</summary>
public sealed class StiPatchLogEntry
{
    /// <summary>Creates an entry.</summary>
    public StiPatchLogEntry(StiPatchLogLevel level, string message)
    {
        Level = level;
        Message = message;
    }

    /// <summary>Severity.</summary>
    public StiPatchLogLevel Level { get; }

    /// <summary>The message, without any level marker.</summary>
    public string Message { get; }

    /// <inheritdoc />
    public override string ToString() => $"{Level}: {Message}";
}

/// <summary>Formatting for the built-in sinks.</summary>
internal static class StiPatchLogWriter
{
    internal const string TraceCategory = "Stimulsoft.Patch";

    internal static void Write(StiPatchLogTarget target, Action<StiPatchLogEntry>? sink, StiPatchLogEntry entry)
    {
        switch (target)
        {
            case StiPatchLogTarget.Console:
                global::System.Console.WriteLine(ForConsole(entry));
                break;

            case StiPatchLogTarget.Trace:
                // Trace (not TraceSource) so the host's existing listeners receive it,
                // and it stays silent until someone configures one.
                Trace.WriteLine(ForTrace(entry), TraceCategory);
                break;

            case StiPatchLogTarget.Sink:
                sink?.Invoke(entry);
                break;
        }
    }

    private static string ForConsole(StiPatchLogEntry entry) => entry.Level switch
    {
        StiPatchLogLevel.Warning => "! " + entry.Message,
        StiPatchLogLevel.Error => "ERROR: " + entry.Message,
        StiPatchLogLevel.Debug => "· " + entry.Message,
        _ => "✓ " + entry.Message,
    };

    private static string ForTrace(StiPatchLogEntry entry) => $"[{entry.Level}] {entry.Message}";
}
