using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace RangeForge.Execution.Proxy;

/// <summary>A proxy match/replace rule (regex) applied to requests or responses.</summary>
public sealed class MatchReplaceRule
{
    public bool Enabled { get; set; } = true;
    /// <summary>ReqUrl | ReqHeader | ReqBody | RespBody</summary>
    public string Target { get; set; } = "RespBody";
    public string Match { get; set; } = "";
    public string Replace { get; set; } = "";
}

/// <summary>A captured request/response pair seen by the proxy.</summary>
public sealed class HttpExchange
{
    public int Id { get; set; }
    public DateTime Time { get; set; } = DateTime.Now;
    public string Method { get; set; } = "";
    public string Url { get; set; } = "";
    public string Host { get; set; } = "";
    public bool Https { get; set; }
    public int Status { get; set; }
    public long Ms { get; set; }
    public long Length { get; set; }
    public string RequestText { get; set; } = "";
    public string ResponseText { get; set; } = "";
}

public sealed class InterceptedRequest
{
    public string Method = "GET";
    public string Url = "";
    public List<KeyValuePair<string, string>> Headers = new();
    public string Body = "";
    public bool Https;
}

public sealed class InterceptDecision
{
    public bool Drop;
    public string Method = "GET";
    public string Url = "";
    public List<KeyValuePair<string, string>> Headers = new();
    public string Body = "";
}

/// <summary>
/// Local intercepting HTTP/S proxy. Point a browser at 127.0.0.1:&lt;port&gt;. HTTP is
/// forwarded and captured; HTTPS is MITM'd using <see cref="CertAuthority"/> (install
/// the CA to trust it). One request per connection (Connection: close) for simplicity.
/// Authorized testing only.
/// </summary>
public sealed class ProxyServer
{
    private readonly CertAuthority _ca;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private int _counter;

    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.All,
        UseCookies = false,
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
    })
    { Timeout = TimeSpan.FromSeconds(30) };

    private static readonly HashSet<string> Hop = new(StringComparer.OrdinalIgnoreCase)
    { "Host","Connection","Proxy-Connection","Keep-Alive","Transfer-Encoding","Upgrade",
      "Content-Length","Accept-Encoding","Proxy-Authorization" };

    public ProxyServer(CertAuthority ca) => _ca = ca;

    public event Action<HttpExchange>? OnExchange;
    public bool Intercept { get; set; }
    public Func<InterceptedRequest, Task<InterceptDecision>>? InterceptHandler { get; set; }
    public bool IsRunning => _listener != null;

    /// <summary>Match/replace rules applied live to requests/responses.</summary>
    public List<MatchReplaceRule> Rules { get; } = new();
    /// <summary>If set and returns false for a URL, the request is blocked (out of scope).</summary>
    public Func<string, bool>? InScope { get; set; }

    private string ApplyRules(string target, string input)
    {
        foreach (var r in Rules)
            if (r.Enabled && r.Target == target && r.Match.Length > 0)
                try { input = Regex.Replace(input, r.Match, r.Replace ?? ""); } catch { }
        return input;
    }

    public void Start(int port)
    {
        Stop();
        _cts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Loopback, port);
        _listener.Start();
        _ = AcceptLoop(_listener, _cts.Token);
    }

    public void Stop()
    {
        try { _cts?.Cancel(); _listener?.Stop(); } catch { }
        _listener = null; _cts = null;
    }

    private async Task AcceptLoop(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(ct); }
            catch { break; }
            _ = Task.Run(() => HandleClient(client, ct));
        }
    }

    private async Task HandleClient(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                using var netStream = client.GetStream();
                var first = await ReadRequestAsync(netStream, ct);
                if (first is null) return;

                if (first.Method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
                    await HandleConnect(netStream, first.Target, ct);
                else
                    await ForwardAndReply(netStream, first, https: false, hostOverride: null, ct);
            }
            catch { /* connection-level error — drop */ }
        }
    }

    private async Task HandleConnect(Stream clientStream, string hostPort, CancellationToken ct)
    {
        var host = hostPort.Split(':')[0];
        var ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
        await clientStream.WriteAsync(ok, ct);

        using var ssl = new SslStream(clientStream, false);
        try
        {
            await ssl.AuthenticateAsServerAsync(_ca.LeafFor(host), false,
                System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13, false);
        }
        catch { return; }

        var req = await ReadRequestAsync(ssl, ct);
        if (req is null) return;
        // Preserve the full host:port for the upstream URL (dropping the port would send
        // non-443 HTTPS to 443). The leaf cert only needs the hostname.
        await ForwardAndReply(ssl, req, https: true, hostOverride: hostPort, ct);
    }

    private async Task ForwardAndReply(Stream client, RawRequest req, bool https, string? hostOverride, CancellationToken ct)
    {
        // Build absolute URL
        string url = req.Target.StartsWith("http", StringComparison.OrdinalIgnoreCase)
            ? req.Target
            : $"{(https ? "https" : "http")}://{hostOverride ?? HeaderValue(req, "Host")}{req.Target}";

        // Scope gate: drop out-of-scope requests when a scope filter is active.
        if (InScope is not null && !InScope(url))
        {
            await WriteSimple(client, 403, "Blocked: out of scope (RangeForge proxy)", ct);
            OnExchange?.Invoke(new HttpExchange
            {
                Id = System.Threading.Interlocked.Increment(ref _counter),
                Method = req.Method, Url = url, Https = https, Status = 403,
                Host = Uri.TryCreate(url, UriKind.Absolute, out var hu) ? hu.Host : "",
                ResponseText = "Blocked: out of scope"
            });
            return;
        }

        // Intercept (edit / drop) if enabled
        var method = req.Method;
        var headers = req.Headers;
        var bodyText = Encoding.UTF8.GetString(req.Body);
        if (Intercept && InterceptHandler is not null)
        {
            var decision = await InterceptHandler(new InterceptedRequest
            { Method = method, Url = url, Headers = headers, Body = bodyText, Https = https });
            if (decision.Drop)
            {
                await WriteSimple(client, 502, "Dropped by RangeForge proxy", ct);
                return;
            }
            method = decision.Method; url = decision.Url; headers = decision.Headers; bodyText = decision.Body;
        }

        // Request match/replace rules
        if (Rules.Count > 0)
        {
            url = ApplyRules("ReqUrl", url);
            bodyText = ApplyRules("ReqBody", bodyText);
            if (Rules.Any(r => r.Enabled && r.Target == "ReqHeader"))
                headers = headers.Select(h => new KeyValuePair<string, string>(h.Key, ApplyRules("ReqHeader", h.Value))).ToList();
        }

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var exchange = new HttpExchange
        {
            Id = System.Threading.Interlocked.Increment(ref _counter),
            Method = method, Url = url, Https = https,
            Host = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : (hostOverride ?? ""),
            RequestText = BuildReqText(method, url, headers, bodyText)
        };

        try
        {
            using var outReq = new HttpRequestMessage(new HttpMethod(method), url);
            var bodyBytes = Encoding.UTF8.GetBytes(bodyText);
            if (bodyBytes.Length > 0) outReq.Content = new ByteArrayContent(bodyBytes);
            foreach (var h in headers)
            {
                if (Hop.Contains(h.Key)) continue;
                if (h.Key.StartsWith("Content-", StringComparison.OrdinalIgnoreCase))
                    outReq.Content?.Headers.TryAddWithoutValidation(h.Key, h.Value);
                else
                    outReq.Headers.TryAddWithoutValidation(h.Key, h.Value);
            }

            using var resp = await Http.SendAsync(outReq, ct);
            var respBody = await resp.Content.ReadAsByteArrayAsync(ct);
            sw.Stop();

            // Response match/replace rules (text content only)
            if (Rules.Any(r => r.Enabled && r.Target == "RespBody"))
            {
                var mt = resp.Content.Headers.ContentType?.MediaType ?? "";
                if (mt.Length == 0 || mt.Contains("text") || mt.Contains("json") || mt.Contains("html") || mt.Contains("javascript") || mt.Contains("xml"))
                    respBody = Encoding.UTF8.GetBytes(ApplyRules("RespBody", Encoding.UTF8.GetString(respBody)));
            }

            exchange.Status = (int)resp.StatusCode;
            exchange.Ms = sw.ElapsedMilliseconds;
            exchange.Length = respBody.Length;
            exchange.ResponseText = BuildRespText(resp, respBody);

            await WriteResponse(client, resp, respBody, ct);
        }
        catch (Exception ex)
        {
            exchange.Status = 0;
            exchange.ResponseText = "Proxy error: " + ex.Message;
            try { await WriteSimple(client, 502, "RangeForge proxy error: " + ex.Message, ct); } catch { }
        }
        finally { OnExchange?.Invoke(exchange); }
    }

    // ---- response writing ----
    private static async Task WriteResponse(Stream client, HttpResponseMessage resp, byte[] body, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.Append($"HTTP/1.1 {(int)resp.StatusCode} {resp.ReasonPhrase}\r\n");
        foreach (var h in resp.Headers)
            if (!IsSkippedResp(h.Key)) sb.Append($"{h.Key}: {string.Join(", ", h.Value)}\r\n");
        foreach (var h in resp.Content.Headers)
            if (!IsSkippedResp(h.Key)) sb.Append($"{h.Key}: {string.Join(", ", h.Value)}\r\n");
        sb.Append($"Content-Length: {body.Length}\r\nConnection: close\r\n\r\n");
        await client.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct);
        if (body.Length > 0) await client.WriteAsync(body, ct);
        await client.FlushAsync(ct);
    }

    private static bool IsSkippedResp(string k) =>
        k.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
        k.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) ||
        k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
        k.Equals("Connection", StringComparison.OrdinalIgnoreCase);

    private static async Task WriteSimple(Stream client, int code, string message, CancellationToken ct)
    {
        var body = Encoding.UTF8.GetBytes(message);
        var head = $"HTTP/1.1 {code} RangeForge\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
        await client.WriteAsync(Encoding.ASCII.GetBytes(head), ct);
        await client.WriteAsync(body, ct);
        await client.FlushAsync(ct);
    }

    // ---- request parsing ----
    private sealed class RawRequest
    {
        public string Method = "", Target = "", Version = "";
        public List<KeyValuePair<string, string>> Headers = new();
        public byte[] Body = Array.Empty<byte>();
    }

    private static string HeaderValue(RawRequest r, string name) =>
        r.Headers.FirstOrDefault(h => h.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value ?? "";

    private static async Task<RawRequest?> ReadRequestAsync(Stream s, CancellationToken ct)
    {
        var headerBytes = new List<byte>(1024);
        var one = new byte[1];
        int matched = 0; // count of matched chars in \r\n\r\n
        while (true)
        {
            int n = await s.ReadAsync(one, ct);
            if (n == 0) return headerBytes.Count == 0 ? null : throw new IOException("truncated");
            headerBytes.Add(one[0]);
            matched = one[0] switch
            {
                (byte)'\r' when matched == 0 || matched == 2 => matched + 1,
                (byte)'\n' when matched == 1 || matched == 3 => matched + 1,
                _ => 0
            };
            if (matched == 4) break;
            if (headerBytes.Count > 256 * 1024) throw new IOException("header too large");
        }

        var text = Encoding.ASCII.GetString(headerBytes.ToArray());
        var lines = text.Split("\r\n");
        var reqLine = lines[0].Split(' ');
        if (reqLine.Length < 3) return null;
        var r = new RawRequest { Method = reqLine[0], Target = reqLine[1], Version = reqLine[2] };
        for (int i = 1; i < lines.Length; i++)
        {
            if (string.IsNullOrEmpty(lines[i])) continue;
            var c = lines[i].IndexOf(':');
            if (c <= 0) continue;
            r.Headers.Add(new(lines[i][..c].Trim(), lines[i][(c + 1)..].Trim()));
        }

        var cl = HeaderValue(r, "Content-Length");
        if (int.TryParse(cl, out var len) && len > 0)
        {
            var body = new byte[len];
            int off = 0;
            while (off < len)
            {
                int n = await s.ReadAsync(body.AsMemory(off, len - off), ct);
                if (n == 0) break;
                off += n;
            }
            r.Body = body;
        }
        return r;
    }

    private static string BuildReqText(string method, string url, List<KeyValuePair<string, string>> headers, string body)
    {
        var sb = new StringBuilder();
        sb.Append($"{method} {url}\r\n");
        foreach (var h in headers) sb.Append($"{h.Key}: {h.Value}\r\n");
        if (!string.IsNullOrEmpty(body)) sb.Append("\r\n").Append(Truncate(body));
        return sb.ToString();
    }

    private static string BuildRespText(HttpResponseMessage resp, byte[] body)
    {
        var sb = new StringBuilder();
        sb.Append($"HTTP/1.1 {(int)resp.StatusCode} {resp.ReasonPhrase}\r\n");
        foreach (var h in resp.Headers) sb.Append($"{h.Key}: {string.Join(", ", h.Value)}\r\n");
        foreach (var h in resp.Content.Headers) sb.Append($"{h.Key}: {string.Join(", ", h.Value)}\r\n");
        sb.Append("\r\n").Append(Truncate(Encoding.UTF8.GetString(body)));
        return sb.ToString();
    }

    private static string Truncate(string s) => s.Length > 200_000 ? s[..200_000] + "\n…(truncated)" : s;
}
