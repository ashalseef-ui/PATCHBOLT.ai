namespace PatchBolt.Application;

public sealed record InventoryImportResult(int Imported, int Updated, IReadOnlyList<string> Conflicts);

public interface IInventoryRepository
{
    Task<InventoryImportResult> ImportAsync(
        IReadOnlyList<DiscoveredComputer> computers, CancellationToken cancellationToken);
    Task<InventoryImportResult> ImportAsync(
        IReadOnlyList<DiscoveredComputer> computers, string actor, CancellationToken cancellationToken);
    Task<bool> RetireIdentityAsync(
        string hostname, string expectedObjectGuid, CancellationToken cancellationToken);
}

public interface IInventoryImportService
{
    Task<InventoryImportResult> ImportSelectedAsync(
        IReadOnlyList<DiscoveredComputer> currentPreview,
        IReadOnlyList<string> selectedObjectGuids,
        CancellationToken cancellationToken);
    Task<InventoryImportResult> ImportSelectedAsync(
        IReadOnlyList<DiscoveredComputer> currentPreview,
        IReadOnlyList<string> selectedObjectGuids,
        string actor,
        CancellationToken cancellationToken);
}

public sealed class InventoryImportService(IInventoryRepository repository) : IInventoryImportService
{
    public Task<InventoryImportResult> ImportSelectedAsync(
        IReadOnlyList<DiscoveredComputer> currentPreview,
        IReadOnlyList<string> selectedObjectGuids,
        CancellationToken cancellationToken)
        => ImportSelectedAsync(currentPreview, selectedObjectGuids, "PatchBolt", cancellationToken);

    public Task<InventoryImportResult> ImportSelectedAsync(
        IReadOnlyList<DiscoveredComputer> currentPreview,
        IReadOnlyList<string> selectedObjectGuids,
        string actor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(currentPreview);
        ArgumentNullException.ThrowIfNull(selectedObjectGuids);
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);

        if (selectedObjectGuids.Count is < 1 or > 5000)
            throw new ArgumentException("Select between 1 and 5,000 directory computers.", nameof(selectedObjectGuids));

        var selected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var value in selectedObjectGuids)
        {
            if (!Guid.TryParse(value, out var parsed) || !selected.Add(parsed.ToString("D")))
                throw new ArgumentException("The selection contains an invalid or duplicate directory identity.", nameof(selectedObjectGuids));
        }

        var matches = currentPreview
            .Where(pc => Guid.TryParse(pc.ObjectGuid, out var parsed) && selected.Contains(parsed.ToString("D")))
            .ToArray();

        if (matches.Length != selected.Count)
            throw new InvalidOperationException("One or more selected directory objects are no longer present in the current discovery preview. Refresh discovery and try again.");

        return repository.ImportAsync(matches, actor, cancellationToken);
    }
}
