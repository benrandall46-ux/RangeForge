using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace RangeForge.App.Services;

/// <summary>Minimal themed text-input dialog, built in code (no XAML).</summary>
public static class Prompt
{
    public static string? Show(Window owner, string title, string message, string initial = "", bool multiline = false)
    {
        var win = new Window
        {
            Title = title, Owner = owner, Width = multiline ? 560 : 460, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize,
            Background = new SolidColorBrush(Color.FromRgb(0x0F, 0x14, 0x20)),
            Foreground = new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xFB))
        };

        var root = new StackPanel { Margin = new Thickness(16) };
        root.Children.Add(new TextBlock
        {
            Text = message, Foreground = win.Foreground, Margin = new Thickness(0, 0, 0, 8), TextWrapping = TextWrapping.Wrap
        });

        var box = new TextBox
        {
            Text = initial, Padding = new Thickness(6, 4, 6, 4),
            Background = new SolidColorBrush(Color.FromRgb(0x23, 0x30, 0x47)),
            Foreground = win.Foreground, CaretBrush = win.Foreground,
            BorderBrush = new SolidColorBrush(Color.FromRgb(0x3A, 0x4A, 0x63)),
            AcceptsReturn = multiline,
            Height = multiline ? 220 : double.NaN,
            TextWrapping = multiline ? TextWrapping.NoWrap : TextWrapping.NoWrap,
            VerticalScrollBarVisibility = multiline ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled,
            FontFamily = multiline ? new System.Windows.Media.FontFamily("Consolas") : new System.Windows.Media.FontFamily("Segoe UI")
        };
        root.Children.Add(box);

        string? result = null;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        var ok = new Button { Content = "OK", Padding = new Thickness(14, 6, 14, 6), Margin = new Thickness(0, 0, 8, 0), IsDefault = true,
            Background = new SolidColorBrush(Color.FromRgb(0xC0, 0x39, 0x2B)), Foreground = Brushes.White, BorderThickness = new Thickness(0) };
        var cancel = new Button { Content = "Cancel", Padding = new Thickness(14, 6, 14, 6), IsCancel = true,
            Background = new SolidColorBrush(Color.FromRgb(0x34, 0x40, 0x4F)), Foreground = Brushes.White, BorderThickness = new Thickness(0) };
        ok.Click += (_, _) => { result = box.Text; win.DialogResult = true; };
        cancel.Click += (_, _) => { win.DialogResult = false; };
        buttons.Children.Add(ok); buttons.Children.Add(cancel);
        root.Children.Add(buttons);

        win.Content = root;
        box.Focus(); box.SelectAll();
        return win.ShowDialog() == true ? result : null;
    }
}
