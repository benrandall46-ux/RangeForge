using System.Drawing;              // System.Drawing.Common
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

namespace RangeForge.App.Services;

/// <summary>Captures a screenshot of the virtual desktop to a PNG (for OSCP evidence).</summary>
public static class EvidenceService
{
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
    private const int SM_XVIRTUALSCREEN = 76, SM_YVIRTUALSCREEN = 77, SM_CXVIRTUALSCREEN = 78, SM_CYVIRTUALSCREEN = 79;

    public static string CaptureScreen(string dir)
    {
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, $"shot_{DateTime.Now:yyyyMMdd_HHmmss}.png");
        int x = GetSystemMetrics(SM_XVIRTUALSCREEN), y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int w = GetSystemMetrics(SM_CXVIRTUALSCREEN), h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if (w <= 0 || h <= 0) { w = 1920; h = 1080; x = 0; y = 0; }
        using var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp)) g.CopyFromScreen(x, y, 0, 0, new Size(w, h));
        bmp.Save(path, ImageFormat.Png);
        return path;
    }

    /// <summary>Copies an existing image into the evidence dir; returns the new path.</summary>
    public static string Import(string sourceFile, string dir)
    {
        Directory.CreateDirectory(dir);
        var dest = Path.Combine(dir, $"img_{DateTime.Now:yyyyMMdd_HHmmss}{Path.GetExtension(sourceFile)}");
        File.Copy(sourceFile, dest, true);
        return dest;
    }

    public static string ToDataUri(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var ext = Path.GetExtension(path).TrimStart('.').ToLowerInvariant();
        var mime = ext is "jpg" or "jpeg" ? "image/jpeg" : ext is "gif" ? "image/gif" : "image/png";
        return $"data:{mime};base64,{Convert.ToBase64String(bytes)}";
    }
}
