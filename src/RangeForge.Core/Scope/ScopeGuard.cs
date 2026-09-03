using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace RangeForge.Core.Scope;

public sealed record ScopeDecision(bool Allowed, string Reason);

/// <summary>
/// Decides whether a target is in scope for a profile. A target is allowed if it
/// matches ANY entry: an IP inside a CIDR entry, or a host/URL matching a domain
/// glob entry. Fail-closed: anything that doesn't match is blocked.
/// </summary>
public static class ScopeGuard
{
    public static ScopeDecision Check(string? target, ScopeProfile? profile)
    {
        if (profile is null)
            return new(false, "No active scope profile. Select one on the Scope screen.");
        if (string.IsNullOrWhiteSpace(target))
            return new(false, "No target specified.");

        var host = ExtractHost(target.Trim());
        if (string.IsNullOrEmpty(host))
            return new(false, $"Could not parse a host from '{target}'.");

        bool isIp = IPAddress.TryParse(host, out var ip);

        foreach (var e in profile.Entries)
        {
            if (e.EntryType.Equals("cidr", StringComparison.OrdinalIgnoreCase) && isIp)
            {
                if (IpInCidr(ip!, e.Value))
                    return new(true, $"'{host}' is within {e.Value} ({profile.Name}).");
            }
            else if (e.EntryType.Equals("domain", StringComparison.OrdinalIgnoreCase) && !isIp)
            {
                if (DomainMatches(host, e.Value))
                    return new(true, $"'{host}' matches {e.Value} ({profile.Name}).");
            }
        }
        return new(false, $"'{host}' is NOT in scope profile '{profile.Name}'. Run blocked.");
    }

    /// <summary>Strip scheme/port/path so we compare a bare host or IP.</summary>
    public static string ExtractHost(string target)
    {
        if (target.Contains("://") &&
            Uri.TryCreate(target, UriKind.Absolute, out var uri))
            return uri.Host;

        // strip trailing path
        var slash = target.IndexOf('/');
        if (slash >= 0) target = target[..slash];
        // strip :port (but not part of IPv6 — keep it simple: only if single colon)
        var colon = target.IndexOf(':');
        if (colon >= 0 && target.IndexOf(':', colon + 1) < 0)
            target = target[..colon];
        return target;
    }

    /// <summary>IPv4 CIDR containment.</summary>
    public static bool IpInCidr(IPAddress ip, string cidr)
    {
        var parts = cidr.Split('/');
        if (parts.Length != 2) return false;
        if (!IPAddress.TryParse(parts[0], out var network)) return false;
        if (!int.TryParse(parts[1], out var prefix)) return false;
        if (ip.AddressFamily != AddressFamily.InterNetwork ||
            network.AddressFamily != AddressFamily.InterNetwork) return false;
        if (prefix < 0 || prefix > 32) return false;

        uint ipBits = ToUInt(ip);
        uint netBits = ToUInt(network);
        if (prefix == 0) return true;
        uint mask = prefix == 32 ? 0xFFFFFFFF : ~(0xFFFFFFFFu >> prefix);
        return (ipBits & mask) == (netBits & mask);
    }

    private static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    /// <summary>Glob domain match: "*.thm" matches "box.thm"; exact matches too.</summary>
    public static bool DomainMatches(string host, string pattern)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        pattern = pattern.TrimEnd('.').ToLowerInvariant();
        if (host == pattern) return true;
        var rx = "^" + Regex.Escape(pattern).Replace("\\*", "[^.]+") + "$";
        return Regex.IsMatch(host, rx);
    }
}
