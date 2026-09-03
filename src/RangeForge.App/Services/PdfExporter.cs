using System.Diagnostics;
using System.IO;

namespace RangeForge.App.Services;

/// <summary>Converts an HTML report to PDF using headless Edge/Chrome (no extra deps).</summary>
public static class PdfExporter
{
    private static readonly string[] Candidates =
    {
        @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        @"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        @"C:\Program Files\Google\Chrome\Application\chrome.exe",
        @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    };

    public static string? FindBrowser() => Candidates.FirstOrDefault(File.Exists);

    /// <summary>Returns the PDF path, or throws if no headless browser is available.</summary>
    public static async Task<string> ToPdfAsync(string htmlPath, CancellationToken ct = default)
    {
        var browser = FindBrowser()
            ?? throw new FileNotFoundException("No Edge/Chrome found for PDF export.");
        var pdfPath = Path.ChangeExtension(htmlPath, ".pdf");
        var uri = new Uri(htmlPath).AbsoluteUri;

        var psi = new ProcessStartInfo
        {
            FileName = browser,
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardError = true,
        };
        // A unique user-data-dir forces a fresh instance, so it works even when the
        // browser is already running (otherwise --print-to-pdf is silently ignored).
        var udd = Path.Combine(Path.GetTempPath(), "rf_pdf_" + Guid.NewGuid().ToString("N"));
        psi.ArgumentList.Add("--headless=new");
        psi.ArgumentList.Add("--disable-gpu");
        psi.ArgumentList.Add($"--user-data-dir={udd}");
        psi.ArgumentList.Add("--no-pdf-header-footer");
        psi.ArgumentList.Add($"--print-to-pdf={pdfPath}");
        psi.ArgumentList.Add(uri);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Could not start browser.");
        await proc.WaitForExitAsync(ct);
        try { Directory.Delete(udd, true); } catch { /* best effort */ }

        // headless=new sometimes needs a moment to flush the file
        for (int i = 0; i < 20 && !File.Exists(pdfPath); i++) await Task.Delay(150, ct);
        if (!File.Exists(pdfPath)) throw new IOException("PDF was not produced.");
        return pdfPath;
    }
}
