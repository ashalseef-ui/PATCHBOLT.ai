namespace PatchBolt.Application;

public sealed record DiscoveredComputer(
    string Name, string OperatingSystem, string DistinguishedName,
    string ObjectGuid, string Role, DateTimeOffset? LastLogonUtc, string OperatingSystemVersion = "");

public sealed record DiscoveryPreview(
    int TotalWindowsComputers, int Workstations, int Servers, int DomainControllers,
    int SkippedStaleOrUnsupported, IReadOnlyList<DiscoveredComputer> Computers);

public interface IActiveDirectoryDiscovery
{
    Task<DiscoveryPreview> PreviewAsync(string searchBase, int staleDays, CancellationToken cancellationToken);
}
