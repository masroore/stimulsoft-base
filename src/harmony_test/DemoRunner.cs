using System.Data;
using Stimulsoft.Base.Drawing;
using Stimulsoft.Report;
using Stimulsoft.Report.Components;
using Stimulsoft.Report.Dictionary;
using Stimulsoft.Report.Export;

namespace HarmonyTest;

public static class DemoRunner
{
    /// <summary>
    /// Builds the demo report without rendering it. Exposed so the export-matrix
    /// verifier can export the identical document to every supported format.
    /// </summary>
    public static StiReport CreateReport()
    {
        // 1. Build an in-memory data source
        var table = new DataTable("Products");
        table.Columns.Add("Name", typeof(string));
        table.Columns.Add("Price", typeof(decimal));
        table.Columns.Add("Quantity", typeof(int));
        table.Rows.Add("Laptop", 1299.99m, 12);
        table.Rows.Add("Monitor", 349.50m, 25);
        table.Rows.Add("Keyboard", 89.00m, 40);
        table.Rows.Add("Mouse", 24.90m, 60);

        // 2. Create a report and register the data
        // The StiReport constructor always installs its own default Letter-sized
        // page (Pages.Add in the ctor), so it has to be dropped before adding the
        // page this demo builds. Otherwise every exported document starts with a
        // blank page, and the report silently renders two pages instead of one.
        var report = new StiReport();
        report.Pages.Clear();
        report.RenderedPages.Clear();
        report.RegData("Products", table);

        // For code-built reports the dictionary needs an explicit data source
        // entry (name + columns), otherwise the compiled script cannot resolve
        // the data source. Order matters: add to dictionary, attach the table,
        // then fill the column definitions.
        var dataSource = new StiDataTableSource("Products", "Products");
        report.Dictionary.DataSources.Add(dataSource);
        dataSource.DataTable = table;
        dataSource.FillColumns();

        // 3. Build a simple template in code
        // Default page unit is inches; A4 = 8.27 x 11.69
        var page = new StiPage(report)
        {
            Orientation = StiPageOrientation.Portrait,
            PageWidth = 8.27,
            PageHeight = 11.69
        };
        report.Pages.Add(page);

        // Title band. The title cannot be a bare component on the page: the band
        // flow lays bands out sequentially from the top and ignores a plain
        // component's coordinates, so a loose title ends up underneath the header
        // band. Putting it in a report-title band makes the engine stack
        // title -> header -> data -> footer.
        var titleBand = new StiReportTitleBand { Name = "TitleBand", Height = 0.5 };
        page.Components.Add(titleBand);

        titleBand.Components.Add(new StiText(new RectangleD(0, 0, page.PageWidth, 0.5))
        {
            Text = "Products Report (Stimulsoft Engine Demo)"
        });

        // Header band (column captions)
        var headerBand = new StiHeaderBand { Name = "HeaderBand", Height = 0.3 };
        page.Components.Add(headerBand);

        headerBand.Components.Add(new StiText(new RectangleD(0, 0, 4, 0.3)) { Text = "Name" });
        headerBand.Components.Add(new StiText(new RectangleD(4, 0, 2, 0.3)) { Text = "Price" });
        headerBand.Components.Add(new StiText(new RectangleD(6, 0, 2, 0.3)) { Text = "Quantity" });

        // Data band (one row per record)
        var dataBand = new StiDataBand { Name = "DataBand", DataSourceName = "Products", Height = 0.25 };
        page.Components.Add(dataBand);

        dataBand.Components.Add(new StiText(new RectangleD(0, 0, 4, 0.25)) { Text = "{Products.Name}" });
        dataBand.Components.Add(new StiText(new RectangleD(4, 0, 2, 0.25)) { Text = "{Products.Price}" });
        dataBand.Components.Add(new StiText(new RectangleD(6, 0, 2, 0.25)) { Text = "{Products.Quantity}" });

        // Footer band (total)
        var footerBand = new StiFooterBand { Name = "FooterBand", Height = 0.3 };
        page.Components.Add(footerBand);

        footerBand.Components.Add(new StiText(new RectangleD(0, 0, page.PageWidth, 0.3))
        {
            Text = "Total price: {Sum(Products.Price)}"
        });

        return report;
    }

    public static void Run(bool hasLicenseKey)
    {
        Console.WriteLine("=== Stimulsoft Reports Engine Demo ===");
        Console.WriteLine($"Engine version: {StiVersion.Version}");
        Console.WriteLine(hasLicenseKey
            ? "License key: set."
            : "License key: none - relying solely on the patched trial gates.");

        try
        {
            var report = CreateReport();

            // No watermark cleanup happens here: StiPatcher removes the trial
            // decision inside the engine, so the exporters emit their normal
            // licensed output and nothing has to be stripped afterwards.
            report.Render();
            Console.WriteLine($"Rendered pages: {report.RenderedPages.Count}");

            Directory.CreateDirectory("output");
            var pdfPath = Path.Combine("output", "ProductsReport.pdf");
            var pngPath = Path.Combine("output", "ProductsReport.png");

            // Delete before exporting. The negative-control runs deliberately write
            // watermarked files to this same name, so if an export failed (a viewer
            // holding the file open, say) the stale watermarked file would survive and
            // look exactly like a broken patch. Deleting first makes that impossible,
            // and the delete throws instead of leaving the old file behind.
            foreach (var stale in new[] { pdfPath, pngPath })
            {
                if (File.Exists(stale)) File.Delete(stale);
            }

            report.ExportDocument(StiExportFormat.Pdf, pdfPath);
            var imageSettings = new StiImageExportSettings(StiImageType.Png)
            {
                ImageResolution = 96,
                MultipleFiles = false,
                PageRange = new StiPagesRange(1)
            };
            report.ExportDocument(StiExportFormat.ImagePng, pngPath, imageSettings);

            ReportOutput("PDF", pdfPath);
            ReportOutput("PNG", pngPath);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Demo failed: {ex.Message}");
            Console.WriteLine(ex.StackTrace);
        }
    }

    /// <summary>
    /// Prints the exported file together with its size and write time, and fails loudly
    /// when the export produced nothing - a silently missing file means the export was
    /// rejected and any file still on disk is stale.
    /// </summary>
    private static void ReportOutput(string label, string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
            throw new IOException($"export produced no file: {Path.GetFullPath(path)}");

        Console.WriteLine($"{label}: {info.FullName} ({info.Length} bytes, written {info.LastWriteTime:HH:mm:ss})");
    }
}
