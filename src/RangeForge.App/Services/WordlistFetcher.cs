using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace RangeForge.App.Services;

/// <summary>
/// Fetches a curated set of common (small) SecLists wordlists over HTTPS and returns their
/// contents so they can be imported into SQL. Public, benign wordlists; user-initiated.
/// </summary>
public static class WordlistFetcher
{
    public sealed record Entry(string Name, string Url, string Category);

    private const string Raw = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/";

    public static readonly List<Entry> Catalog = new()
    {
        new("seclists-web-common",       Raw + "Discovery/Web-Content/common.txt",                                  "Web content discovery (dirb common)"),
        new("seclists-web-big",          Raw + "Discovery/Web-Content/directory-list-2.3-small.txt",                "Web content discovery (dirbuster small)"),
        new("seclists-raft-dirs",        Raw + "Discovery/Web-Content/raft-small-directories.txt",                  "Web directories (raft small)"),
        new("seclists-top-usernames",    Raw + "Usernames/top-usernames-shortlist.txt",                             "Common usernames (shortlist)"),
        new("seclists-common-usernames", Raw + "Usernames/Names/names.txt",                                         "Usernames (names)"),
        new("seclists-top-passwords",    Raw + "Passwords/Common-Credentials/10-million-password-list-top-1000.txt","Top 1000 passwords"),
        new("seclists-top-passwords-10k",Raw + "Passwords/Common-Credentials/10-million-password-list-top-10000.txt","Top 10k passwords"),
        new("seclists-default-creds",    Raw + "Passwords/Default-Credentials/default-passwords.csv",               "Default credentials (vendor)"),
        new("seclists-subdomains",       Raw + "Discovery/DNS/subdomains-top1million-5000.txt",                     "Subdomains (top 5000)"),
    };

    public static async Task<string> FetchAsync(Entry e, CancellationToken ct = default)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RangeForge/1.0");
        return await http.GetStringAsync(e.Url, ct);
    }
}
