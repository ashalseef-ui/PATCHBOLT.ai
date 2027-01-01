using System.Text;

namespace PatchBolt.Application;

public static class AuditCsvFormatter
{
    public static byte[] Format(IReadOnlyList<AuditEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        var builder = new StringBuilder();
        builder.AppendLine("Id,OccurredUtc,Actor,Action,Resource,Outcome");
        foreach (var item in events)
        {
            builder.Append(item.Id.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(',');
            AppendCell(builder, item.OccurredUtc.ToUniversalTime().ToString("O"));
            builder.Append(',');
            AppendCell(builder, item.Actor);
            builder.Append(',');
            AppendCell(builder, item.Action);
            builder.Append(',');
            AppendCell(builder, item.Resource);
            builder.Append(',');
            AppendCell(builder, item.Outcome);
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
