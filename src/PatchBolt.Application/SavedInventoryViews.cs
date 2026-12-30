namespace PatchBolt.Application;

public sealed record SavedInventoryView(
    string Id,
    string Name,
    string CreatedBy,
    DeviceFilter Filter,
    DateTimeOffset CreatedUtc,
    DateTimeOffset UpdatedUtc);

public interface ISavedInventoryViewRepository
{
    Task<IReadOnlyList<SavedInventoryView>> GetAllAsync(CancellationToken cancellationToken);
    Task<SavedInventoryView> CreateAsync(string name, string createdBy, DeviceFilter filter, CancellationToken cancellationToken);
    Task<bool> DeleteAsync(string id, CancellationToken cancellationToken);
}
