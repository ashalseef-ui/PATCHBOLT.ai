using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class AuditCsvFormatterTests
{
    [Fact]
    public void Export_quotes_fields_and_neutralizes_spreadsheet_formulas()
    {
        var events = new[]
        {
            new AuditEvent(7, DateTimeOffset.Parse("2026-12-30T10:00:00Z"), "DOMAIN\\alice",
                "Inventory, import", "=HYPERLINK(\"https://invalid\")"),
            new AuditEvent(8, DateTimeOffset.Parse("2026-12-30T10:01:00Z"), "+cmd",
                "Audit\r\nInjected", "Normal \"quoted\" text"),
            new AuditEvent(9, DateTimeOffset.Parse("2026-12-30T10:02:00Z"), "DOMAIN\\bob",
                "Leading space", "  =SUM(1,1)")
        };

        var csv = System.Text.Encoding.UTF8.GetString(AuditCsvFormatter.Format(events));
        Assert.Contains("\"'=HYPERLINK", csv);
        Assert.Contains("\"Inventory, import\"", csv);
        Assert.Contains("\"Audit\r\nInjected\"", csv);
        Assert.Contains("\"Normal \"\"quoted\"\" text\"", csv);
        Assert.Contains("\"'+cmd\"", csv);
        Assert.Contains("\"'  =SUM(1,1)\"", csv);
    }

    [Fact]
    public void Export_includes_header_when_no_events_exist()
    {
        var csv = System.Text.Encoding.UTF8.GetString(AuditCsvFormatter.Format(Array.Empty<AuditEvent>()));
        Assert.Contains("Id,OccurredUtc,Actor,Action,Outcome", csv);
    }
}
