using System;
using WinForms = System.Windows.Forms;

namespace RangeForge.App.Services;

/// <summary>
/// Lightweight desktop toast via a tray NotifyIcon. Used for listener connects,
/// new BeEF hooks, and Critical/High findings. Fails silently if the tray is unavailable.
/// </summary>
public sealed class Notifier : IDisposable
{
    private WinForms.NotifyIcon? _icon;
    public bool Enabled { get; set; } = true;

    public void Init()
    {
        try
        {
            _icon = new WinForms.NotifyIcon
            {
                Icon = LoadAppIcon() ?? System.Drawing.SystemIcons.Shield,
                Visible = true,
                Text = "RangeForge"
            };
        }
        catch { _icon = null; }
    }

    /// <summary>The app's own icon (embedded in the exe) for the tray; null if it can't be read.</summary>
    private static System.Drawing.Icon? LoadAppIcon()
    {
        try
        {
            var exe = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
            return exe is null ? null : System.Drawing.Icon.ExtractAssociatedIcon(exe);
        }
        catch { return null; }
    }

    public void Notify(string title, string message, bool warning = false)
    {
        if (!Enabled || _icon is null) return;
        try
        {
            _icon.BalloonTipTitle = title;
            _icon.BalloonTipText = message.Length > 240 ? message[..240] : message;
            _icon.BalloonTipIcon = warning ? WinForms.ToolTipIcon.Warning : WinForms.ToolTipIcon.Info;
            _icon.ShowBalloonTip(5000);
        }
        catch { }
    }

    public void Dispose()
    {
        try { if (_icon is not null) { _icon.Visible = false; _icon.Dispose(); } } catch { }
        _icon = null;
    }
}
