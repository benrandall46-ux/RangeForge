using System.Text.RegularExpressions;
using RangeForge.Core.Abstractions;
using RangeForge.Core.Models;
using RangeForge.Plugins.Manifest;

namespace RangeForge.Plugins;

/// <summary>
/// Turns a manifest (Python/binary/C++ tool) into an ITool. No C# per tool needed:
/// this one adapter drives every external script the same way, which is what lets you
/// add scripts later and port to C++ while keeping the Python original.
/// </summary>
public sealed class ScriptToolAdapter : ITool
{
    private readonly ToolManifest _m;

    public ScriptToolAdapter(ToolManifest m)
    {
        _m = m;
        Metadata = new ToolMetadata
        {
            Id = m.Id,
            Name = m.Name,
            Description = m.Description,
            Version = m.Version,
            Runner = m.Runner,
            Category = Enum.TryParse<ToolCategory>(m.Category, true, out var c) ? c : ToolCategory.Utility,
            DefaultExecutor = m.DefaultExecutor.Equals("kali", StringComparison.OrdinalIgnoreCase)
                ? ExecutorKind.Ssh : ExecutorKind.Local,
            Tags = m.Tags.ToArray()
        };
        Parameters = m.Parameters.Select(p => p.ToParameter()).ToList();
    }

    public ToolMetadata Metadata { get; }
    public IReadOnlyList<ToolParameter> Parameters { get; }

    public async Task<ToolRun> ExecuteAsync(ToolContext ctx, IProgress<string> output, CancellationToken ct)
    {
        var run = new ToolRun { ToolId = _m.Id };

        // C++ native module: load the DLL and call its export in-process (local only).
        if (_m.Runner.Equals("cpp-dll", StringComparison.OrdinalIgnoreCase))
            return RunCpp(ctx, output);

        // Resolve where the entry file lives on the chosen executor.
        // Local -> the manifest folder. Remote(Kali) -> ctx.WorkingDirectory (deployed dir).
        bool remote = ctx.Executor.Name != "Local";
        string entryPath = remote
            ? CombineUnix(ctx.WorkingDirectory ?? $"~/rangeforge/{_m.Id}", _m.Entry)
            : Path.Combine(_m.LocalFolder, _m.Entry);

        string interpreter = _m.Runner switch
        {
            "python" => remote ? "python3" : "python",
            "binary" => "",           // entry is the executable itself
            _ => remote ? "python3" : "python"
        };

        var args = _m.ArgTemplate.Select(a => Substitute(a, ctx)).ToList();
        string command = string.IsNullOrEmpty(interpreter)
            ? Quote(entryPath) + " " + string.Join(' ', args.Select(Quote))
            : $"{interpreter} {Quote(entryPath)} {string.Join(' ', args.Select(Quote))}";

        // Interactive input() scripts: feed the named params' values, in order.
        var stdin = _m.StdinPrompts.Select(k => ctx.Get(k) ?? "").ToList();

        run.CommandLine = command;
        output.Report($"[exec:{ctx.Executor.Name}] {command}");

        var result = await ctx.Executor.RunAsync(command, stdin.Count > 0 ? stdin : null, output, ct);
        run.ExitCode = result.ExitCode;
        run.StdOut = result.StdOut;
        run.StdErr = result.StdErr;
        if (result.TimedOut) run.Error = "Execution timed out.";

        // Optional: lift a summary finding from stdout.
        if (!string.IsNullOrWhiteSpace(_m.FindingRegex))
        {
            var mtch = Regex.Match(result.StdOut, _m.FindingRegex, RegexOptions.IgnoreCase | RegexOptions.Multiline);
            if (mtch.Success)
            {
                run.Findings.Add(new Finding
                {
                    Title = $"{_m.Name}: match",
                    Severity = Severity.Info,
                    Source = _m.Id,
                    Target = ctx.Target,
                    Description = mtch.Value.Trim()
                });
            }
        }
        return run;
    }

    private ToolRun RunCpp(ToolContext ctx, IProgress<string> output)
    {
        var run = new ToolRun { ToolId = _m.Id };
        var dllPath = Path.Combine(_m.LocalFolder, _m.Entry);
        var argsJson = System.Text.Json.JsonSerializer.Serialize(ctx.Values);
        run.CommandLine = $"cpp-dll {dllPath}::{_m.Export}";
        output.Report($"[cpp-dll] {_m.Export}({dllPath})");
        try
        {
            var result = CppInvoker.Invoke(dllPath, _m.Export, argsJson);
            run.StdOut = result;
            output.Report(result);
            if (!string.IsNullOrWhiteSpace(_m.FindingRegex))
            {
                var mtch = Regex.Match(result, _m.FindingRegex!, RegexOptions.IgnoreCase | RegexOptions.Multiline);
                if (mtch.Success)
                    run.Findings.Add(new Finding
                    {
                        Title = $"{_m.Name}: match", Severity = Severity.Info, Source = _m.Id,
                        Target = ctx.Target, Description = mtch.Value.Trim()
                    });
            }
        }
        catch (Exception ex) { run.Error = ex.Message; output.Report("[cpp-dll] error: " + ex.Message); }
        return run;
    }

    private string Substitute(string token, ToolContext ctx)
    {
        return Regex.Replace(token, @"\{\{(?<k>[^}]+)\}\}", m =>
        {
            var key = m.Groups["k"].Value.Trim();
            return ctx.Get(key) ?? "";
        });
    }

    private static string Quote(string s) =>
        string.IsNullOrEmpty(s) ? "\"\"" : (s.Contains(' ') && !s.StartsWith('"') ? $"\"{s}\"" : s);

    private static string CombineUnix(string a, string b) => $"{a.TrimEnd('/')}/{b}";
}
