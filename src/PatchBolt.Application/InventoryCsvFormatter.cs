using System.Text;
using PatchBolt.Core;

namespace PatchBolt.Application;

public static class InventoryCsvFormatter
{
    public static byte[] Format(IReadOnlyList<Device> devices)
    {
        ArgumentNullException.ThrowIfNull(devices);
        var builder = new StringBuilder();
        builder.AppendLine("Hostname,ADReportedOperatingSystem,ADReportedOperatingSystemVersion,ScanVerifiedOperatingSystem,ScanVerifiedEdition,ScanVerifiedVersion,ScanVerifiedBuild,ScanMode,PendingReboot,MissingUpdateCount,Role,LifecycleStatus,LifecycleSupportEndDate,LifecycleMessage,LifecycleEvidence,IPAddress,Subnet,PatchStatus,LastScanUtc,AdObjectGuid,IdentityStatus");
        foreach (var device in devices)
        {
            AppendCell(builder, device.Hostname); builder.Append(',');
            AppendCell(builder, device.OperatingSystem); builder.Append(',');
            AppendCell(builder, device.OperatingSystemVersion); builder.Append(',');
            AppendCell(builder, device.ScanOperatingSystem); builder.Append(',');
            AppendCell(builder, device.ScanEdition); builder.Append(',');
            AppendCell(builder, device.ScanVersion); builder.Append(',');
            AppendCell(builder, device.ScanBuild); builder.Append(',');
            AppendCell(builder, device.ScanMode); builder.Append(',');
            AppendCell(builder, device.ScanPendingReboot?.ToString() ?? ""); builder.Append(',');
            AppendCell(builder, device.ScanMissingUpdateCount?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? ""); builder.Append(',');
            AppendCell(builder, device.Role); builder.Append(',');
            AppendCell(builder, device.LifecycleStatus); builder.Append(',');
            AppendCell(builder, device.LifecycleSupportEndDate?.ToString("yyyy-MM-dd") ?? ""); builder.Append(',');
            AppendCell(builder, device.LifecycleMessage); builder.Append(',');
            AppendCell(builder, device.LifecycleEvidence); builder.Append(',');
            AppendCell(builder, device.IpAddress); builder.Append(',');
            AppendCell(builder, device.Subnet); builder.Append(',');
            AppendCell(builder, device.Status); builder.Append(',');
            AppendCell(builder, device.LastScanUtc?.ToUniversalTime().ToString("O") ?? ""); builder.Append(',');
            AppendCell(builder, device.ObjectGuid); builder.Append(',');
            AppendCell(builder, device.IdentityStatus);
            builder.AppendLine();
        }
        return new UTF8Encoding(encoderShouldEmitUTF8Identifier: true).GetBytes(builder.ToString());
    }

    private static void AppendCell(StringBuilder builder, string? value)
    {
        value ??= string.Empty;
        var firstMeaningful = value.TrimStart(' ', '\t', '\r', '\n');
        if (value.Length > 0 &&
            (firstMeaningful.Length == 0 || firstMeaningful[0] is '=' or '+' or '-' or '@' ||
             value[0] is '\t' or '\r' or '\n'))
            value = "'" + value;
        builder.Append('"').Append(value.Replace("\"", "\"\"", StringComparison.Ordinal)).Append('"');
    }
}
