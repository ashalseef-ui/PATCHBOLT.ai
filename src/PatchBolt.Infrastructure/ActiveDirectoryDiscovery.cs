using System.DirectoryServices;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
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
            "objectGUID", "lastLogonTimestamp", "userAccountControl", "primaryGroupID"]);
        var found = new List<DiscoveredComputer>();
        var skipped = 0;
        using var results = search.FindAll();
        foreach (SearchResult item in results)
        {
            ct.ThrowIfCancellationRequested();
            string Value(string key) => item.Properties[key].Count > 0
                ? Convert.ToString(item.Properties[key][0], CultureInfo.InvariantCulture) ?? "" : "";
            var name = Value("name");
            if (!Regex.IsMatch(name, @"^[A-Za-z0-9._-]{1,63}$")) { skipped++; continue; }

            DateTimeOffset? lastLogon = null;
            if (long.TryParse(Value("lastLogonTimestamp"), out var fileTime) && fileTime > 0)
                lastLogon = DateTimeOffset.FromFileTime(fileTime);
            var stale = staleDays > 0 && (lastLogon is null || lastLogon < DateTimeOffset.UtcNow.AddDays(-staleDays));
            if (stale) { skipped++; continue; }

            var os = Value("operatingSystem");
            var uac = int.TryParse(Value("userAccountControl"), out var flags) ? flags : 0;
            var primaryGroup = Value("primaryGroupID");
            var isDc = (uac & 0x2000) != 0 || primaryGroup is "516" or "521";
            var role = isDc ? "Domain controller" :
                os.Contains("Server", StringComparison.OrdinalIgnoreCase) ? "Member server" : "Workstation";
            var guid = item.Properties["objectGUID"].Count > 0 && item.Properties["objectGUID"][0] is byte[] bytes && bytes.Length == 16
                ? new Guid(bytes).ToString("D") : "";
            found.Add(new DiscoveredComputer(name, os, Value("distinguishedName"), guid, role, lastLogon));
        }

        return new DiscoveryPreview(found.Count, found.Count(x => x.Role == "Workstation"),
            found.Count(x => x.Role == "Member server"), found.Count(x => x.Role == "Domain controller"),
            skipped, found.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToArray());
    }
}
