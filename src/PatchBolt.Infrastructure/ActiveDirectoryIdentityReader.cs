using System.DirectoryServices;
using System.Globalization;
using System.Runtime.Versioning;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Fresh, exact-name Active Directory lookup. It is read-only and fails closed on missing,
/// disabled, malformed or ambiguous computer objects.
/// </summary>
public sealed class ActiveDirectoryIdentityReader : IActiveDirectoryIdentityReader
{
    public Task<CurrentDirectoryEndpointIdentity?> ReadCurrentAsync(
        string hostname, string searchBase, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Active Directory identity lookup requires Windows.");
        if (string.IsNullOrWhiteSpace(hostname) || hostname.Length > 63 ||
            hostname.Any(c => !(char.IsAsciiLetterOrDigit(c) || c == '-')) ||
            hostname[0] == '-' || hostname[^1] == '-')
            throw new ArgumentException("Invalid computer hostname.", nameof(hostname));
        if (searchBase.Length > 512 || searchBase.Contains('\n') || searchBase.Contains('\r'))
            throw new ArgumentException("Invalid configured LDAP search base.", nameof(searchBase));

        return Task.Run(() => Read(hostname.Trim(), searchBase, cancellationToken), cancellationToken);
    }

    [SupportedOSPlatform("windows")]
    private static CurrentDirectoryEndpointIdentity? Read(
        string hostname, string searchBase, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var root = string.IsNullOrWhiteSpace(searchBase)
            ? new DirectoryEntry()
            : new DirectoryEntry("LDAP://" + searchBase);
        var escaped = EscapeLdapFilterValue(hostname + "$");
        using var search = new DirectorySearcher(root,
            $"(&(objectCategory=computer)(sAMAccountName={escaped}))")
        {
            PageSize = 2,
            SizeLimit = 2,
            ClientTimeout = TimeSpan.FromSeconds(15),
            ServerTimeLimit = TimeSpan.FromSeconds(10),
            SearchScope = SearchScope.Subtree
        };
        search.PropertiesToLoad.AddRange(["name", "objectGUID", "distinguishedName", "userAccountControl"]);
        using var results = search.FindAll();
        cancellationToken.ThrowIfCancellationRequested();

        if (results.Count == 0) return null;
        if (results.Count != 1)
            throw new InvalidOperationException("Active Directory returned multiple computer objects for one hostname.");

        var item = results[0];
        string Value(string key) => item.Properties[key].Count > 0
            ? Convert.ToString(item.Properties[key][0], CultureInfo.InvariantCulture) ?? "" : "";

        if (!int.TryParse(Value("userAccountControl"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var flags) ||
            (flags & 0x2) != 0)
            return null;

        if (item.Properties["objectGUID"].Count == 0 ||
            item.Properties["objectGUID"][0] is not byte[] bytes || bytes.Length != 16)
            throw new InvalidOperationException("Active Directory computer object has no valid object GUID.");

        var distinguishedName = Value("distinguishedName");
        var domainParts = distinguishedName.Split(',')
            .Select(part => part.Trim())
            .Where(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .Select(part => part[3..]);
        var domain = string.Join(".", domainParts);
        if (string.IsNullOrWhiteSpace(domain))
            throw new InvalidOperationException("Could not determine the endpoint domain from its distinguished name.");

        return new CurrentDirectoryEndpointIdentity(
            Value("name"), new Guid(bytes).ToString("D"), domain, distinguishedName);
    }

    internal static string EscapeLdapFilterValue(string value) =>
        value.Replace("\\", "\\5c", StringComparison.Ordinal)
            .Replace("*", "\\2a", StringComparison.Ordinal)
            .Replace("(", "\\28", StringComparison.Ordinal)
            .Replace(")", "\\29", StringComparison.Ordinal)
            .Replace("\0", "\\00", StringComparison.Ordinal);
}
