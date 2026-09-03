using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using RangeForge.App.Services;
using RangeForge.Core.Models;
using RangeForge.Plugins.Manifest;

namespace RangeForge.App;

public partial class ToolEditorWindow : Window
{
    private readonly string _pluginsRoot;
    private readonly ToolManifest? _existing;   // null = new tool
    public string? CreatedFolder { get; private set; }

    private static readonly string[] TextExts = { ".py", ".sh", ".ps1", ".rb", ".pl", ".txt", ".js" };

    public sealed class ParamRow
    {
        public string Key { get; set; } = "";
        public string Label { get; set; } = "";
        public string Type { get; set; } = "Text";
        public bool Required { get; set; }
        public string Default { get; set; } = "";
        public string Options { get; set; } = "";
    }

    private readonly ObservableCollection<ParamRow> _rows = new();

    public ToolEditorWindow(string pluginsRoot, ToolManifest? existing = null)
    {
        InitializeComponent();
        _pluginsRoot = pluginsRoot;
        _existing = existing;
        TypeColumn.ItemsSource = Enum.GetNames(typeof(ParameterType));
        ParamGrid.ItemsSource = _rows;

        if (existing != null) LoadForEdit(existing);
    }

    private void LoadForEdit(ToolManifest m)
    {
        Title = "Edit Tool";
        HeaderTitle.Text = "Edit tool: " + m.Name;
        SaveButton.Content = "Save Changes";

        IdBox.Text = m.Id; IdBox.IsEnabled = false;
        NameBox.Text = m.Name;
        SelectCombo(CategoryCombo, m.Category);
        SelectCombo(RunnerCombo, m.Runner);
        SelectCombo(ExecutorCombo, m.DefaultExecutor);
        VersionBox.Text = m.Version ?? "1.0";
        TagsBox.Text = string.Join(", ", m.Tags);
        DescBox.Text = m.Description ?? "";
        ArgTemplateBox.Text = string.Join(" ", m.ArgTemplate);
        StdinBox.Text = string.Join(", ", m.StdinPrompts);
        FindingRegexBox.Text = m.FindingRegex ?? "";

        foreach (var p in m.Parameters)
            _rows.Add(new ParamRow
            {
                Key = p.Key, Label = p.Label, Type = p.Type, Required = p.Required,
                Default = p.Default?.ToString() ?? "",
                Options = p.Options is null ? "" : string.Join("|", p.Options)
            });

        // File is fixed when editing — hide the picker and load the script.
        var entryPath = Path.Combine(m.LocalFolder, m.Entry);
        FileBox.Text = entryPath;
        FileBox.IsEnabled = false;
        BrowseButton.Visibility = Visibility.Collapsed;
        TryLoadScript(entryPath);
        ScriptHint.Text = $"Editing {m.Entry}. Save writes changes back to this file.";
    }

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Choose the script or binary to import",
            Filter = "Scripts & binaries (*.py;*.sh;*.exe;*.ps1;*.rb;*.pl)|*.py;*.sh;*.exe;*.ps1;*.rb;*.pl|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog() != true) return;

        FileBox.Text = dlg.FileName;
        var baseName = Path.GetFileNameWithoutExtension(dlg.FileName);
        if (string.IsNullOrWhiteSpace(IdBox.Text))
            IdBox.Text = System.Text.RegularExpressions.Regex.Replace(baseName, "[^a-zA-Z0-9_-]", "-").ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(NameBox.Text)) NameBox.Text = baseName;
        if (dlg.FileName.EndsWith(".py", StringComparison.OrdinalIgnoreCase)) SelectCombo(RunnerCombo, "python");
        else if (dlg.FileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) SelectCombo(RunnerCombo, "binary");
        TryLoadScript(dlg.FileName);
    }

    private void TryLoadScript(string path)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        if (File.Exists(path) && TextExts.Contains(ext))
        {
            try { ScriptBox.Text = File.ReadAllText(path); }
            catch (Exception ex) { ScriptHint.Text = "Could not read script: " + ex.Message; }
        }
        else if (File.Exists(path))
        {
            ScriptBox.IsReadOnly = true;
            ScriptBox.Text = "(binary file — not shown)";
        }
    }

    private void Detect_Click(object sender, RoutedEventArgs e)
    {
        var code = ScriptBox.Text;
        if (string.IsNullOrWhiteSpace(code) && File.Exists(FileBox.Text.Trim()))
        {
            try { code = File.ReadAllText(FileBox.Text.Trim()); ScriptBox.Text = code; } catch { }
        }

        var result = ScriptScanner.Scan(code);

        if (result.Parameters.Count > 0)
        {
            if (_rows.Count > 0 &&
                MessageBox.Show("Replace the current parameter rows with the detected ones?",
                    "Detect parameters", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            {
                ScriptHint.Text = "Detection canceled — kept existing parameters.";
                return;
            }

            _rows.Clear();
            foreach (var p in result.Parameters)
                _rows.Add(new ParamRow
                {
                    Key = p.Key, Label = p.Label, Type = p.Type,
                    Required = p.Required, Default = p.Default
                });
            ArgTemplateBox.Text = string.Join(" ", result.ArgTemplate);
            StdinBox.Text = string.Join(", ", result.StdinPrompts);
        }

        ScriptHint.Text = string.Join("   ", result.Notes);
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Text = "";
        try
        {
            ParamGrid.CommitEdit(DataGridEditingUnit.Row, true);
            bool isEdit = _existing != null;

            var draft = new PluginWriter.Draft
            {
                Id = IdBox.Text.Trim(),
                Name = NameBox.Text.Trim(),
                Category = ComboText(CategoryCombo) ?? "Utility",
                Description = string.IsNullOrWhiteSpace(DescBox.Text) ? null : DescBox.Text.Trim(),
                Version = string.IsNullOrWhiteSpace(VersionBox.Text) ? "1.0" : VersionBox.Text.Trim(),
                Runner = ComboText(RunnerCombo) ?? "python",
                DefaultExecutor = ComboText(ExecutorCombo) ?? "local",
                Tags = SplitCsv(TagsBox.Text),
                Parameters = BuildParameters(),
                ArgTemplate = SplitWhitespace(ArgTemplateBox.Text),
                StdinPrompts = SplitCsv(StdinBox.Text),
                FindingRegex = FindingRegexBox.Text,
                ScriptContent = (ScriptBox.IsReadOnly || string.IsNullOrEmpty(ScriptBox.Text)) ? null : ScriptBox.Text
            };

            if (isEdit)
            {
                draft.ExistingFolder = _existing!.LocalFolder;
                draft.Entry = _existing.Entry;
            }
            else
            {
                draft.SourceFilePath = FileBox.Text.Trim();
            }

            CreatedFolder = PluginWriter.Save(draft, _pluginsRoot);
            DialogResult = true;
            Close();
        }
        catch (Exception ex)
        {
            ErrorText.Text = ex.Message;
        }
    }

    private List<ManifestParameter> BuildParameters()
    {
        var list = new List<ManifestParameter>();
        foreach (var r in _rows)
        {
            if (string.IsNullOrWhiteSpace(r.Key)) continue;
            list.Add(new ManifestParameter
            {
                Key = r.Key.Trim(),
                Label = string.IsNullOrWhiteSpace(r.Label) ? r.Key.Trim() : r.Label.Trim(),
                Type = string.IsNullOrWhiteSpace(r.Type) ? "Text" : r.Type,
                Required = r.Required,
                Default = string.IsNullOrWhiteSpace(r.Default) ? null : r.Default,
                Options = string.IsNullOrWhiteSpace(r.Options)
                    ? null
                    : r.Options.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList()
            });
        }
        return list;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) { DialogResult = false; Close(); }

    private static void SelectCombo(ComboBox cb, string value)
    {
        foreach (ComboBoxItem it in cb.Items)
            if (string.Equals(it.Content?.ToString(), value, StringComparison.OrdinalIgnoreCase))
            { cb.SelectedItem = it; return; }
    }
    private static string? ComboText(ComboBox cb) => (cb.SelectedItem as ComboBoxItem)?.Content?.ToString();

    private static List<string> SplitWhitespace(string? s) =>
        string.IsNullOrWhiteSpace(s) ? new() :
        s.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).ToList();

    private static List<string> SplitCsv(string? s) =>
        string.IsNullOrWhiteSpace(s) ? new() :
        s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}
