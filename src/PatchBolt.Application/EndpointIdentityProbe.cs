using System.Text.Json;

namespace PatchBolt.Application;

/// <summary>Read-only endpoint facts. AD objectGUID is deliberately not returned by the endpoint.</summary>
public sealed record EndpointIdentityProbeResult(
    string ComputerName,
    string Domain,
    string? HardwareUuid,
    string? MachineGuid,
    DateTimeOffset CollectedUtc);

/// <summary>Transport contract; implementations must perform a temporary, read-only probe and verified cleanup.</summary>
public interface IEndpointIdentityProbe
{
    Task<EndpointIdentityProbeResult> ProbeAsync(string hostname, CancellationToken cancellationToken);
}

public static class EndpointIdentityProbeParser
{
    private const int MaximumPayloadLength = 16 * 1024;

    public static EndpointIdentityProbeResult Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > MaximumPayloadLength)
            throw new FormatException("Endpoint identity probe output is empty or exceeds the allowed size.");

        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !HasUniquePropertyNames(root) ||
                !root.TryGetProperty("schemaVersion", out var version) ||
                !version.TryGetInt32(out var schemaVersion) || schemaVersion != 1)
                throw new FormatException("Endpoint identity probe schema is invalid, ambiguous or unsupported.");

            var computerName = ReadRequiredString(root, "computerName", 63);
            if (!IsValidComputerName(computerName))
                throw new FormatException("Endpoint identity probe returned an invalid computer name.");

            var domain = ReadOptionalString(root, "domain", 255) ?? "";
            if (domain.Any(char.IsControl))
                throw new FormatException("Endpoint identity probe returned an invalid domain value.");

            var hardwareUuid = HardwareIdentityRules.NormalizeHardwareUuid(
                ReadOptionalString(root, "hardwareUuid", 128));
            var machineGuid = HardwareIdentityRules.NormalizeMachineGuid(
                ReadOptionalString(root, "machineGuid", 128));

            var collectedText = ReadRequiredString(root, "collectedUtc", 64);
            if (!HasExplicitUtcOffset(collectedText) ||
                !DateTimeOffset.TryParse(collectedText, System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.None, out var collectedUtc))
                throw new FormatException("Endpoint identity probe timestamp is invalid.");

            return new EndpointIdentityProbeResult(computerName, domain, hardwareUuid, machineGuid, collectedUtc.ToUniversalTime());
        }
        catch (JsonException ex)
        {
            throw new FormatException("Endpoint identity probe output is not valid JSON.", ex);
        }
    }

    private static bool HasExplicitUtcOffset(string value) =>
        value.EndsWith('Z') ||
        (value.Length >= 6 &&
         value[^6] is '+' or '-' &&
         char.IsAsciiDigit(value[^5]) && char.IsAsciiDigit(value[^4]) &&
         value[^3] == ':' &&
         char.IsAsciiDigit(value[^2]) && char.IsAsciiDigit(value[^1]));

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

    private static string ReadRequiredString(JsonElement root, string name, int maximumLength)
    {
        var value = ReadOptionalString(root, name, maximumLength);
        if (string.IsNullOrWhiteSpace(value))
            throw new FormatException($"Endpoint identity probe field '{name}' is missing.");
        return value.Trim();
    }

    private static string? ReadOptionalString(JsonElement root, string name, int maximumLength)
    {
        if (!root.TryGetProperty(name, out var property) || property.ValueKind == JsonValueKind.Null)
            return null;
        if (property.ValueKind != JsonValueKind.String)
            throw new FormatException($"Endpoint identity probe field '{name}' must be a string.");
        var value = property.GetString();
        if (value is null) return null;
        if (value.Length > maximumLength)
            throw new FormatException($"Endpoint identity probe field '{name}' exceeds its allowed length.");
        return value.Trim();
    }

    private static bool IsValidComputerName(string value) =>
        value.Length is > 0 and <= 63 &&
        value.All(character => char.IsAsciiLetterOrDigit(character) || character == '-') &&
        value[0] != '-' && value[^1] != '-';
}

public static class EndpointIdentityProbeAssessmentRules
{
    public static EndpointIdentityAssessment Assess(
        EndpointIdentityBaseline baseline,
        string currentAdObjectGuid,
        string expectedDomain,
        EndpointIdentityProbeResult observation,
        DateTimeOffset? nowUtc = null)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(observation);

        var now = (nowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();
        if (observation.CollectedUtc < now.AddMinutes(-5) || observation.CollectedUtc > now.AddMinutes(2))
            return new(EndpointIdentityDecision.Unverifiable,
                "The endpoint identity observation is stale or has an implausible future timestamp. Run a fresh probe.");

        if (!string.Equals(baseline.Hostname, observation.ComputerName, StringComparison.OrdinalIgnoreCase))
            return new(EndpointIdentityDecision.Mismatch, "The responding endpoint hostname does not match the requested inventory hostname.");

        if (!string.IsNullOrWhiteSpace(expectedDomain) &&
            !string.Equals(expectedDomain, observation.Domain, StringComparison.OrdinalIgnoreCase))
            return new(EndpointIdentityDecision.Mismatch, "The responding endpoint domain does not match the expected Active Directory domain.");

        return EndpointIdentityAssessmentRules.Assess(baseline,
            new EndpointIdentityObservation(observation.ComputerName, currentAdObjectGuid,
                observation.HardwareUuid, observation.MachineGuid));
    }
}
