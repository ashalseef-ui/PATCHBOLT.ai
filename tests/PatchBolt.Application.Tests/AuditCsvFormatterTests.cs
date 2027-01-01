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
        Assert.Contains("Id,OccurredUtc,Actor,Action,Resource,Outcome", csv);
    }

    [Theory]
    [InlineData("-2+3", "\"'-2+3\"")]
    [InlineData("@SUM(A1)", "\"'@SUM(A1)\"")]
    [InlineData("\t=cmd", "\"'\t=cmd\"")]
    [InlineData("\r=cmd", "\"'\r=cmd\"")]
    [InlineData("Plain text", "\"Plain text\"")]
    public void Export_neutralizes_every_formula_leading_character(string outcome, string expectedCell)
    {
        var csv = System.Text.Encoding.UTF8.GetString(AuditCsvFormatter.Format(new[]
        {
            new AuditEvent(1, DateTimeOffset.Parse("2027-01-01T00:00:00Z"), "DOMAIN\\alice", "Test", outcome)
        }));
        Assert.EndsWith(expectedCell + Environment.NewLine, csv);
    }

    [Fact]
    public void Export_contains_only_the_five_audit_columns()
    {
        var csv = System.Text.Encoding.UTF8.GetString(AuditCsvFormatter.Format(new[]
        {
            new AuditEvent(1, DateTimeOffset.Parse("2027-01-01T00:00:00+03:00"), "DOMAIN\\alice", "Test", "ok")
        }));
        var lines = csv.TrimStart('\uFEFF').Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("Id,OccurredUtc,Actor,Action,Resource,Outcome", lines[0]);
        Assert.Equal("1,\"2026-12-31T21:00:00.0000000+00:00\",\"DOMAIN\\alice\",\"Test\",\"\",\"ok\"", lines[1]);
    }
}
