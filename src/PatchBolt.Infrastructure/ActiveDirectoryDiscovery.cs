using System.DirectoryServices;
using System.Globalization;
using System.Runtime.Versioning;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class ActiveDirectoryDiscovery : IActiveDirectoryDiscovery
{
    public Task<DiscoveryPreview> PreviewAsync(string searchBase, int staleDays, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Active Directory discovery requires Windows.");
        if (staleDays is < 0 or > 3650) throw new ArgumentOutOfRangeException(nameof(staleDays));
        if (searchBase.Length > 512 || searchBase.Contains('\n') || searchBase.Contains('\r'))
            throw new ArgumentException("Invalid configured LDAP search base.", nameof(searchBase));

        return Task.Run(() => Read(searchBase, staleDays, cancellationToken), cancellationToken);
    }

    [SupportedOSPlatform("windows")]
    private static DiscoveryPreview Read(string searchBase, int staleDays, CancellationToken ct)
    {
        using var root = string.IsNullOrWhiteSpace(searchBase)
            ? new DirectoryEntry()
            : new DirectoryEntry("LDAP://" + searchBase);
        using var search = new DirectorySearcher(root,
            "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(operatingSystem=*Windows*))")
        {
            PageSize = 500,
            ClientTimeout = TimeSpan.FromSeconds(30),
            ServerTimeLimit = TimeSpan.FromSeconds(25),
            SearchScope = SearchScope.Subtree
        };
        search.PropertiesToLoad.AddRange(["name", "operatingSystem", "distinguishedName",
            "objectGUID", "lastLogonTimestamp", "userAccountControl", "primaryGroupID", "operatingSystemVersion"]);
        var found = new List<DiscoveredComputer>();
        var skipped = 0;
        using var results = search.FindAll();
        foreach (SearchResult item in results)
        {
            ct.ThrowIfCancellationRequested();
            string Value(string key) => item.Properties[key].Count > 0
                ? Convert.ToString(item.Properties[key][0], CultureInfo.InvariantCulture) ?? "" : "";
            var name = Value("name");
            if (!ActiveDirectoryComputerRules.IsValidComputerName(name)) { skipped++; continue; }

            DateTimeOffset? lastLogon = null;
            if (long.TryParse(Value("lastLogonTimestamp"), NumberStyles.Integer,
                    CultureInfo.InvariantCulture, out var fileTime) && fileTime > 0)
            {
                try
                {
                    lastLogon = DateTimeOffset.FromFileTime(fileTime);
                }
                catch (ArgumentOutOfRangeException)
                {
                    // Malformed directory metadata is treated as unknown; the stale rule
                    // will exclude it when stale filtering is enabled.
                }
            }
            var uac = int.TryParse(Value("userAccountControl"), NumberStyles.Integer,
                CultureInfo.InvariantCulture, out var flags) ? flags : 0;
            if (ActiveDirectoryComputerRules.IsDisabled(uac) ||
                ActiveDirectoryComputerRules.IsStale(lastLogon, staleDays, DateTimeOffset.UtcNow))
            {
                skipped++;
                continue;
            }

            var os = Value("operatingSystem");
            var role = ActiveDirectoryComputerRules.ClassifyRole(os, uac, Value("primaryGroupID"));
            var guid = item.Properties["objectGUID"].Count > 0 && item.Properties["objectGUID"][0] is byte[] bytes && bytes.Length == 16
                ? new Guid(bytes).ToString("D") : "";
            found.Add(new DiscoveredComputer(name, os, Value("distinguishedName"), guid, role, lastLogon, Value("operatingSystemVersion")));
        }

        return new DiscoveryPreview(found.Count, found.Count(x => x.Role == "Workstation"),
            found.Count(x => x.Role == "Member server"), found.Count(x => x.Role == "Domain controller"),
            skipped, found.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToArray());
    }
}
