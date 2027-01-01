using System.Text.Json;

namespace PatchBolt.Application;

/// <summary>
/// Validated, successful endpoint scan facts. This is a transport-neutral contract;
/// it does not imply that a remote scan worker or persistence path is enabled.
/// </summary>
public sealed record EndpointScanUpdate(string KnowledgeBase, string Title, string Severity, string? UpdateId = null, int? RevisionNumber = null);

public sealed record EndpointUpdatePolicySnapshot(
    string Status,
    string ServiceState,
    string ServiceStartMode,
    bool? UseWsus,
    string ExecutionIdentity,
    bool? ExecutionTokenElevated,
    bool? AutomaticUpdatesDisabled,
    bool? WindowsUpdateAccessDisabled);

public sealed record EndpointScanResult(
    string ComputerName,
    string Domain,
    string OperatingSystem,
    string Edition,
    string Version,
    string Build,
    string Architecture,
    string ScanMode,
    DateTimeOffset CollectedUtc,
    bool PendingReboot,
    string IpAddress,
    string Subnet,
    string LoggedOnUser,
    IReadOnlyList<EndpointScanUpdate> Updates,
    EndpointUpdatePolicySnapshot? UpdatePolicy);

public static class EndpointScanResultParser
{
    private const int MaximumPayloadLength = 1024 * 1024;
    private const int MaximumUpdates = 5000;

    /// <summary>Parses only a complete successful scan payload; failed scans are not results.</summary>
    public static EndpointScanResult Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > MaximumPayloadLength)
            throw new FormatException("Endpoint scan output is empty or exceeds the allowed size.");

        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !HasUniquePropertyNames(root) ||
                !root.TryGetProperty("schemaVersion", out var schema) ||
                !schema.TryGetInt32(out var schemaVersion) || schemaVersion is not (1 or 2 or 3))
                throw new FormatException("Endpoint scan schema is invalid, ambiguous or unsupported.");

            if (!root.TryGetProperty("ok", out var ok) || ok.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                throw new FormatException("Endpoint scan success flag is missing or invalid.");
            if (!ok.GetBoolean())
                throw new InvalidOperationException("The endpoint reported that its scan failed; failed scans are not accepted as results.");

            var computerName = RequiredString(root, "computerName", 63);
            if (!ActiveDirectoryComputerRules.IsValidComputerName(computerName))
                throw new FormatException("Endpoint scan returned an invalid computer name.");

            var os = RequiredString(root, "os", 256);
            var edition = RequiredString(root, "edition", 128);
            var version = RequiredString(root, "version", 32);
            var build = RequiredString(root, "build", 10);
            if (build.Length == 0 || build.Any(character => !char.IsAsciiDigit(character)))
                throw new FormatException("Endpoint scan build must contain only decimal digits.");

            var architecture = schemaVersion == 1 ? "Unknown" : RequiredString(root, "architecture", 16);
            if (schemaVersion >= 2 && !IsSupportedArchitecture(architecture))
                throw new FormatException("Endpoint scan architecture is missing or unsupported.");
            if (schemaVersion >= 2)
                architecture = architecture.Equals("arm64", StringComparison.OrdinalIgnoreCase)
                    ? "ARM64" : architecture.ToLowerInvariant();

            var scanMode = RequiredString(root, "scanMode", 16);
            if (!scanMode.Equals("Online", StringComparison.OrdinalIgnoreCase) &&
                !scanMode.Equals("Offline", StringComparison.OrdinalIgnoreCase))
                throw new FormatException("Endpoint scan mode must be Online or Offline.");

            scanMode = scanMode.Equals("Online", StringComparison.OrdinalIgnoreCase) ? "Online" : "Offline";

            var collectedText = RequiredString(root, "collectedUtc", 64);
            if (!HasExplicitUtcOffset(collectedText) ||
                !DateTimeOffset.TryParse(collectedText, System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.None, out var collectedUtc))
                throw new FormatException("Endpoint scan collection timestamp must include an explicit UTC offset.");

            if (!root.TryGetProperty("pending", out var pending) ||
                pending.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                throw new FormatException("Endpoint scan pending-reboot flag is missing or invalid.");

            if (!root.TryGetProperty("updates", out var updates) || updates.ValueKind != JsonValueKind.Array ||
                updates.GetArrayLength() > MaximumUpdates)
                throw new FormatException("Endpoint scan update list is missing, invalid or exceeds the allowed count.");

            var parsedUpdates = new List<EndpointScanUpdate>(updates.GetArrayLength());
            foreach (var update in updates.EnumerateArray())
            {
                if (update.ValueKind != JsonValueKind.Object || !HasUniquePropertyNames(update))
                    throw new FormatException("Endpoint scan contains an invalid or ambiguous update record.");

                var updateId = OptionalString(update, "updateId", 36);
                int? revisionNumber = null;
                if (update.TryGetProperty("revisionNumber", out var revision))
                {
                    if (!revision.TryGetInt32(out var parsedRevision) || parsedRevision < 1)
                        throw new FormatException("Endpoint update revision number is invalid.");
                    revisionNumber = parsedRevision;
                }
                if (schemaVersion == 3 &&
                    (!Guid.TryParseExact(updateId, "D", out var parsedUpdateId) ||
                     !string.Equals(updateId, parsedUpdateId.ToString("D"), StringComparison.OrdinalIgnoreCase) ||
                     revisionNumber is null))
                    throw new FormatException("Endpoint update identity is missing or invalid.");

                parsedUpdates.Add(new EndpointScanUpdate(
                    OptionalString(update, "kb", 256) ?? "",
                    RequiredString(update, "title", 512),
                    OptionalString(update, "severity", 64) ?? "",
                    updateId,
                    revisionNumber));
            }

            var policy = ParsePolicy(root);
            return new EndpointScanResult(
                computerName,
                OptionalString(root, "domain", 255) ?? "",
                os,
                edition,
                version,
                build,
                architecture,
                scanMode,
                collectedUtc.ToUniversalTime(),
                pending.GetBoolean(),
                OptionalString(root, "ip", 512) ?? "",
                OptionalString(root, "subnet", 512) ?? "",
                OptionalString(root, "loggeduser", 256) ?? "",
                parsedUpdates,
                policy);
        }
        catch (JsonException ex)
        {
            throw new FormatException("Endpoint scan output is not valid JSON.", ex);
        }
    }

    private static EndpointUpdatePolicySnapshot? ParsePolicy(JsonElement root)
    {
        if (!root.TryGetProperty("updatePolicy", out var policy) || policy.ValueKind == JsonValueKind.Null)
            return null;
        if (policy.ValueKind != JsonValueKind.Object || !HasUniquePropertyNames(policy))
            throw new FormatException("Endpoint update-policy snapshot is invalid or ambiguous.");

        return new EndpointUpdatePolicySnapshot(
            OptionalString(policy, "status", 128) ?? "unknown",
            OptionalString(policy, "serviceState", 64) ?? "unknown",
            OptionalString(policy, "serviceStartMode", 64) ?? "unknown",
            OptionalBoolean(policy, "useWsus"),
            OptionalString(policy, "executionIdentity", 256) ?? "unknown",
            OptionalBoolean(policy, "executionTokenElevated"),
            OptionalBoolean(policy, "automaticUpdatesDisabled"),
            OptionalBoolean(policy, "windowsUpdateAccessDisabled"));
    }

    private static string RequiredString(JsonElement element, string name, int maximumLength)
    {
        var value = OptionalString(element, name, maximumLength);
        if (string.IsNullOrWhiteSpace(value))
            throw new FormatException($"Endpoint scan field '{name}' is missing.");
        return value;
    }

    private static string? OptionalString(JsonElement element, string name, int maximumLength)
    {
        if (!element.TryGetProperty(name, out var property) || property.ValueKind == JsonValueKind.Null)
            return null;
        if (property.ValueKind != JsonValueKind.String)
            throw new FormatException($"Endpoint scan field '{name}' must be a string.");
        var value = property.GetString();
        if (value is null) return null;
        if (value.Length > maximumLength || value.Any(char.IsControl))
            throw new FormatException($"Endpoint scan field '{name}' is invalid or exceeds its allowed length.");
        return value.Trim();
    }

    private static bool? OptionalBoolean(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var property) || property.ValueKind == JsonValueKind.Null)
            return null;
        if (property.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new FormatException($"Endpoint scan policy field '{name}' must be a boolean.");
        return property.GetBoolean();
    }

    private static bool IsSupportedArchitecture(string value) =>
        value.Equals("x86", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("x64", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("arm64", StringComparison.OrdinalIgnoreCase);

    private static bool HasUniquePropertyNames(JsonElement element)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!names.Add(property.Name))
                return false;
        }
        return true;
    }

    private static bool HasExplicitUtcOffset(string value) =>
        value.EndsWith('Z') ||
        (value.Length >= 6 &&
         value[^6] is '+' or '-' &&
         char.IsAsciiDigit(value[^5]) && char.IsAsciiDigit(value[^4]) &&
         value[^3] == ':' &&
         char.IsAsciiDigit(value[^2]) && char.IsAsciiDigit(value[^1]));
}
