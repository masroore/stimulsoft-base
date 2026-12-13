using System.IO.Compression;
using System.Reflection;
using System.Text;
using HarmonyTest;
using Stimulsoft.Report;
using Stimulsoft.Patch;

namespace ExportMatrix;

/// <summary>
/// Exports one report to every supported format and scans each artifact for trial
/// artefacts. Run it twice - once normally (patched) and once with
/// <c>STI_NO_KEY=1 STI_NO_SIGBYPASS=1</c> (trial path restored) - to prove the
/// detector works and that the patched output is clean in every format, not just
/// PDF and PNG.
/// </summary>
/// <remarks>
/// Usage: <c>ExportMatrix [tag]</c>. The tag names the output subdirectory
/// (<c>output/matrix/&lt;tag&gt;/</c>) so a patched run and a trial run can be diffed.
/// </remarks>
public static class Program
{
    private sealed class Marker
    {
        public Marker(string name, string kind, byte[][] needles)
        {
            Name = name;
            Kind = kind;
            Needles = needles;
        }

        public string Name { get; }
        public string Kind { get; }
        public byte[][] Needles { get; }
    }

    private static readonly StiExportFormat[] Formats =
    {
        StiExportFormat.Pdf,
        StiExportFormat.Xps,
        StiExportFormat.HtmlTable,
        StiExportFormat.HtmlSpan,
        StiExportFormat.HtmlDiv,
        StiExportFormat.Html,
        StiExportFormat.Html5,
        StiExportFormat.Mht,
        StiExportFormat.Rtf,
        StiExportFormat.RtfTable,
        StiExportFormat.RtfWinWord,
        StiExportFormat.RtfTabbedText,
        StiExportFormat.Text,
        StiExportFormat.Csv,
        StiExportFormat.Dif,
        StiExportFormat.Sylk,
        StiExportFormat.ExcelBiff,
        StiExportFormat.ExcelXml,
        StiExportFormat.Excel,
        StiExportFormat.Word,
        StiExportFormat.Ods,
        StiExportFormat.Odt,
        StiExportFormat.PowerPoint,
        StiExportFormat.Xml,
        StiExportFormat.Json,
        StiExportFormat.ImagePng,
        StiExportFormat.ImageJpeg,
        StiExportFormat.ImageBmp,
        StiExportFormat.ImageGif,
        StiExportFormat.ImageTiff,
        StiExportFormat.ImageEmf,
        StiExportFormat.ImageSvg,
        StiExportFormat.Dbf,
    };

    public static int Main(string[] args)
    {
        StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Console));

        var tag = args.Length > 0 ? args[0] : "run";
        var markers = CollectMarkers();
        Console.WriteLine($"[matrix:{tag}] {markers.Count} trial marker(s) armed");

        // Absolute paths: the exporters resolve relative paths against their own base.
        var dir = Path.GetFullPath(Path.Combine("output", "matrix", tag));
        if (Directory.Exists(dir)) Directory.Delete(dir, true);
        Directory.CreateDirectory(dir);
        Console.WriteLine($"[matrix:{tag}] output: {dir}");

        var report = DemoRunner.CreateReport();
        report.Render();
        Console.WriteLine($"[matrix:{tag}] rendered pages: {report.RenderedPages.Count}");

        var dirty = 0;
        var checkedCount = 0;

        foreach (var format in Formats)
        {
            var baseName = format.ToString();
            var path = Path.Combine(dir, baseName + GuessExtension(format));
            try
            {
                report.ExportDocument(format, path);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"{baseName,-16} EXPORT-FAILED  {ex.GetType().Name}: {ex.Message}");
                continue;
            }

            var files = Directory.GetFiles(dir, Path.GetFileNameWithoutExtension(path) + "*");
            if (files.Length == 0)
            {
                Console.WriteLine($"{baseName,-16} NO-OUTPUT");
                continue;
            }

            var hits = new List<string>();
            foreach (var file in files)
            {
                foreach (var marker in markers)
                {
                    if (ContainsMarker(file, marker) && !hits.Contains(marker.Name))
                        hits.Add(marker.Name);
                }
            }

            checkedCount++;
            if (hits.Count == 0)
            {
                Console.WriteLine($"{baseName,-16} CLEAN");
            }
            else
            {
                dirty++;
                Console.WriteLine($"{baseName,-16} DIRTY  <- {string.Join(", ", hits)}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"[matrix:{tag}] formats checked: {checkedCount}, dirty: {dirty}");
        if (dirty > 0)
        {
            // Say this loudly: a dirty run is a negative control, and its artifacts are
            // watermarked on purpose. Nobody should ship or inspect them as output.
            Console.WriteLine($"[matrix:{tag}] NOTE: {dirty} artifact(s) contain trial watermarks BY DESIGN");
            Console.WriteLine($"[matrix:{tag}] NOTE: this is the negative control - do not use {dir} as output");
        }
        return dirty == 0 ? 0 : 1;
    }

    /// <summary>
    /// Builds the marker list at runtime so it survives engine upgrades: the trial
    /// banner images are internal fields, and the two user-visible trial strings are
    /// the ones the engine decodes from base64 in <c>StiExportUtils.CheckPassive</c>.
    /// </summary>
    private static List<Marker> CollectMarkers()
    {
        var markers = new List<Marker>();

        void Text(string name, string kind, string value) =>
            markers.Add(new Marker(name, kind, new[]
            {
                Encoding.UTF8.GetBytes(value),
                Encoding.Unicode.GetBytes(value),
            }));

        Text("trial-over", "text", "Your trial is over!");
        Text("seat-limit", "text", "Your subscription has exceeded the developer seat limit.");

        // The banner the text-based exporters prepend, and the HTML watermark div.
        // "Trial" is a fixture-level heuristic: the demo report's own content never
        // contains the word, so any occurrence means the gate drew its watermark.
        Text("trial-banner", "text", "=== TRIAL ===");
        Text("trial-label", "text", ">Trial<");
        Text("trial-word", "text", "Trial");

        // The PDF watermark draws the vendor word as stroked vector paths, and the
        // page content stream is Flate-compressed.
        Text("pdf-vector-watermark", "pdf-content", "40 0 m 40 100 l 0 100 m 80 100 l S");

        var utils = Type.GetType("Stimulsoft.Report.Export.StiExportUtils, Stimulsoft.Report");
        if (utils != null)
        {
            foreach (var field in new[] { "AdditionalData", "AdditionalData2" })
            {
                var info = utils.GetField(field,
                    BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
                if (info?.GetValue(null) is not string b64 || b64.Length <= 100) continue;

                markers.Add(new Marker(
                    "banner-" + field,
                    "embedded-banner",
                    new[]
                    {
                        Encoding.ASCII.GetBytes(b64),
                        Convert.FromBase64String(b64),
                    }));
            }
        }

        return markers;
    }

    private static bool ContainsMarker(string file, Marker marker)
    {
        var bytes = File.ReadAllBytes(file);
        foreach (var needle in marker.Needles)
        {
            if (ContainsBytes(bytes, needle)) return true;
            if (ContainsBytes(InflatePdfStreams(bytes), needle)) return true;
        }

        // Office/Ods/Odt/Mht outputs are ZIP containers: inflate and scan entries.
        if (bytes.Length > 4 && bytes[0] == 'P' && bytes[1] == 'K')
        {
            try
            {
                using var zip = ZipFile.OpenRead(file);
                foreach (var entry in zip.Entries)
                {
                    using var stream = entry.Open();
                    using var buffer = new MemoryStream();
                    stream.CopyTo(buffer);
                    var entryBytes = buffer.ToArray();
                    foreach (var needle in marker.Needles)
                        if (ContainsBytes(entryBytes, needle)) return true;
                }
            }
            catch
            {
                // Not a readable archive - the raw scan above already covered it.
            }
        }

        return false;
    }

    /// <summary>
    /// Returns every FlateDecode stream body inflated into one buffer. Empty when the
    /// document has no compressed streams (or is not a PDF at all).
    /// </summary>
    private static byte[] InflatePdfStreams(byte[] pdf)
    {
        using var output = new MemoryStream();
        var streamToken = Encoding.ASCII.GetBytes("stream");
        var endToken = Encoding.ASCII.GetBytes("endstream");
        var index = 0;

        while (true)
        {
            var start = IndexOf(pdf, streamToken, index);
            if (start < 0) break;

            var dataStart = start + streamToken.Length;
            if (dataStart < pdf.Length && pdf[dataStart] == (byte)'\r') dataStart++;
            if (dataStart < pdf.Length && pdf[dataStart] == (byte)'\n') dataStart++;

            var end = IndexOf(pdf, endToken, dataStart);
            if (end < 0) break;

            var slice = new byte[end - dataStart];
            Buffer.BlockCopy(pdf, dataStart, slice, 0, slice.Length);
            try
            {
                var inflated = Inflate(slice);
                output.Write(inflated, 0, inflated.Length);
            }
            catch
            {
                // Uncompressed or not a deflate stream - nothing to inflate.
            }

            index = end + endToken.Length;
        }

        return output.ToArray();
    }

    /// <summary>Decompresses a zlib (RFC 1950) payload on either runtime.</summary>
    private static byte[] Inflate(byte[] data)
    {
#if NETFRAMEWORK
        // .NET Framework has no ZLibStream: strip the 2-byte zlib header and
        // hand the raw deflate body to DeflateStream.
        if (data.Length < 3) return Array.Empty<byte>();
        using var input = new MemoryStream(data, 2, data.Length - 2);
        using var deflate = new DeflateStream(input, CompressionMode.Decompress);
        using var result = new MemoryStream();
        deflate.CopyTo(result);
        return result.ToArray();
#else
        using var input = new MemoryStream(data);
        using var zlib = new ZLibStream(input, CompressionMode.Decompress);
        using var result = new MemoryStream();
        zlib.CopyTo(result);
        return result.ToArray();
#endif
    }

    private static int IndexOf(byte[] haystack, byte[] needle, int from)
    {
        var limit = haystack.Length - needle.Length;
        for (var i = Math.Max(0, from); i <= limit; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] == needle[j]) continue;
                match = false;
                break;
            }
            if (match) return i;
        }
        return -1;
    }

    private static bool ContainsBytes(byte[] haystack, byte[] needle) =>
        needle.Length != 0 && IndexOf(haystack, needle, 0) >= 0;

    private static string GuessExtension(StiExportFormat format) => format switch
    {
        StiExportFormat.Pdf => ".pdf",
        StiExportFormat.Xps => ".xps",
        StiExportFormat.HtmlTable or StiExportFormat.HtmlSpan
            or StiExportFormat.HtmlDiv or StiExportFormat.Html => ".html",
        StiExportFormat.Html5 => ".html5.html",
        StiExportFormat.Mht => ".mht",
        StiExportFormat.Text => ".txt",
        StiExportFormat.Csv => ".csv",
        StiExportFormat.Dif => ".dif",
        StiExportFormat.Sylk => ".sylk",
        StiExportFormat.ExcelBiff => ".xls",
        StiExportFormat.ExcelXml => ".excel.xml",
        StiExportFormat.Excel => ".xlsx",
        StiExportFormat.Word => ".docx",
        StiExportFormat.Ods => ".ods",
        StiExportFormat.Odt => ".odt",
        StiExportFormat.PowerPoint => ".pptx",
        StiExportFormat.Xml => ".xml",
        StiExportFormat.Json => ".json",
        StiExportFormat.ImagePng => ".png",
        StiExportFormat.ImageJpeg => ".jpg",
        StiExportFormat.ImageBmp => ".bmp",
        StiExportFormat.ImageGif => ".gif",
        StiExportFormat.ImageTiff => ".tiff",
        StiExportFormat.ImageEmf => ".emf",
        StiExportFormat.ImageSvg => ".svg",
        StiExportFormat.Dbf => ".dbf",
        _ => ".rtf",
    };
}
