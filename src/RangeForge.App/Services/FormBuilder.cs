using System.Windows;
using System.Windows.Controls;
using RangeForge.Core.Models;

namespace RangeForge.App.Services;

/// <summary>
/// Builds a WPF input form from a tool's declared parameters and reads the values
/// back out. This is what makes every tool — built-in, Python, or future C++ —
/// present a proper UI without any per-tool XAML.
/// </summary>
public sealed class FormBuilder
{
    private readonly Dictionary<string, Func<string?>> _readers = new();

    /// <summary>Names of SQL wordlists, used to populate Wordlist-type parameters.</summary>
    public List<string> WordlistNames { get; set; } = new();

    /// <summary>Active target address — pre-fills Target-type parameters when set.</summary>
    public string? DefaultTarget { get; set; }

    public Panel Build(IReadOnlyList<ToolParameter> parameters)
    {
        _readers.Clear();
        var root = new StackPanel { Margin = new Thickness(0) };

        foreach (var p in parameters)
        {
            var block = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            var label = new TextBlock
            {
                Text = p.Required ? $"{p.Label} *" : p.Label,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 3)
            };
            block.Children.Add(label);

            FrameworkElement input = p.Type switch
            {
                ParameterType.Bool => BuildCheck(p),
                ParameterType.Choice => BuildChoice(p),
                ParameterType.Wordlist => BuildWordlist(p),
                ParameterType.Multiline => BuildMultiline(p),
                ParameterType.Secret => BuildSecret(p),
                ParameterType.FilePath => BuildText(p),   // picker can come later
                ParameterType.Target => BuildTarget(p),
                _ => BuildText(p)
            };
            block.Children.Add(input);

            if (!string.IsNullOrWhiteSpace(p.Help))
                block.Children.Add(new TextBlock
                {
                    Text = p.Help,
                    Opacity = 0.7,
                    FontSize = 11,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 2, 0, 0)
                });

            root.Children.Add(block);
        }
        return root;
    }

    public Dictionary<string, string?> ReadValues()
        => _readers.ToDictionary(kv => kv.Key, kv => kv.Value());

    // ---- control factories ----

    private FrameworkElement BuildText(ToolParameter p)
    {
        var tb = new TextBox { Text = p.Default?.ToString() ?? "", MinWidth = 260 };
        _readers[p.Key] = () => tb.Text;
        return tb;
    }

    private FrameworkElement BuildTarget(ToolParameter p)
    {
        var def = p.Default?.ToString();
        if (string.IsNullOrWhiteSpace(def) && !string.IsNullOrWhiteSpace(DefaultTarget)) def = DefaultTarget;
        var tb = new TextBox { Text = def ?? "", MinWidth = 260 };
        _readers[p.Key] = () => tb.Text;
        return tb;
    }

    private FrameworkElement BuildMultiline(ToolParameter p)
    {
        var tb = new TextBox
        {
            Text = p.Default?.ToString() ?? "",
            AcceptsReturn = true, TextWrapping = TextWrapping.Wrap,
            MinHeight = 60, VerticalScrollBarVisibility = ScrollBarVisibility.Auto
        };
        _readers[p.Key] = () => tb.Text;
        return tb;
    }

    private FrameworkElement BuildSecret(ToolParameter p)
    {
        var pb = new PasswordBox { MinWidth = 260 };
        _readers[p.Key] = () => pb.Password;
        return pb;
    }

    private FrameworkElement BuildCheck(ToolParameter p)
    {
        bool def = p.Default is bool b ? b : bool.TryParse(p.Default?.ToString(), out var pb) && pb;
        var cb = new CheckBox { IsChecked = def };
        _readers[p.Key] = () => (cb.IsChecked == true) ? "true" : "false";
        return cb;
    }

    private FrameworkElement BuildWordlist(ToolParameter p)
    {
        var cb = new ComboBox { MinWidth = 260, IsEditable = true };  // editable: allow a raw path too
        foreach (var n in WordlistNames) cb.Items.Add(n);
        cb.Text = p.Default?.ToString() ?? "";
        _readers[p.Key] = () => cb.Text;
        return cb;
    }

    private FrameworkElement BuildChoice(ToolParameter p)
    {
        var cb = new ComboBox { MinWidth = 260 };
        if (p.Options != null) foreach (var o in p.Options) cb.Items.Add(o);
        cb.SelectedItem = p.Default?.ToString();
        if (cb.SelectedItem is null && cb.Items.Count > 0) cb.SelectedIndex = 0;
        _readers[p.Key] = () => cb.SelectedItem?.ToString();
        return cb;
    }
}
