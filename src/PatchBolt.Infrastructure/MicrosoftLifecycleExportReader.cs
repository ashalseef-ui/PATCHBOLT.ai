using System.Globalization;
using System.IO.Compression;
using System.Text.RegularExpressions;
using ExcelDataReader;

namespace PatchBolt.Infrastructure;

public sealed record MicrosoftLifecycleRecord(
    int SourceRow,
    string ProductListingName,
    string Edition,
    string Release,
    string AzureFeature,
    string SupportPolicy,
    DateOnly? StartDate,
    DateOnly? MainstreamEndDate,
    DateOnly? ExtendedEndDate,
    DateOnly? RetirementDate,
    DateOnly? ReleaseStartDate,
    DateOnly? ReleaseEndDate,
    string DocsUrl);

public sealed record MicrosoftLifecycleWorkbook(
    IReadOnlyList<MicrosoftLifecycleRecord> Records,
    int WindowsRecordCount,
    int Windows10RecordCount,
    int Windows11RecordCount,
    int WindowsServerRecordCount);

public static class MicrosoftLifecycleExportReader
{
    private static readonly string[] RequiredHeaders =
    [
        "Product Listing Name", "Edition", "Release", "Azure Feature",
        "Support Policy", "Start Date", "Mainstream End Date", "Extended End Date",
        "Retirement Date", "Release Start Date", "Release End Date"
    ];

    public static MicrosoftLifecycleWorkbook Read(Stream workbookStream)
    {
        ArgumentNullException.ThrowIfNull(workbookStream);
        XlsxArchiveSafetyValidator.Validate(workbookStream);
        using var reader = ExcelReaderFactory.CreateReader(workbookStream);
        var headers = ReadHeaders(reader);
        var rows = new List<MicrosoftLifecycleRecord>();
        var rowNumber = 0;

        while (reader.Read())
        {
            rowNumber++;
            var product = GetText(reader, headers, "Product Listing Name");
            if (string.IsNullOrWhiteSpace(product))
                continue;

            var supportPolicy = GetText(reader, headers, "Support Policy");
            if (supportPolicy.Length > 0 &&
                !new[] { "Fixed", "Modern", "Component" }.Contains(supportPolicy, StringComparer.OrdinalIgnoreCase))
                throw new InvalidDataException($"Unsupported lifecycle policy '{supportPolicy}' at source row {rowNumber + 1}.");

            rows.Add(new MicrosoftLifecycleRecord(
                rowNumber + 1,
                product,
                GetText(reader, headers, "Edition"),
                GetText(reader, headers, "Release"),
                GetText(reader, headers, "Azure Feature"),
                supportPolicy,
                GetDate(reader, headers, "Start Date", rowNumber),
                GetDate(reader, headers, "Mainstream End Date", rowNumber),
                GetDate(reader, headers, "Extended End Date", rowNumber),
                GetDate(reader, headers, "Retirement Date", rowNumber),
                GetDate(reader, headers, "Release Start Date", rowNumber),
                GetDate(reader, headers, "Release End Date", rowNumber),
                GetText(reader, headers, "DocsUrl", "Docs Url")));
        }

        if (rows.Count == 0)
            throw new InvalidDataException("The Microsoft lifecycle workbook contains no product records.");

        var windows = rows.Where(row => row.ProductListingName.Contains("Windows", StringComparison.OrdinalIgnoreCase)).ToArray();
        var windows10 = windows.Count(row => row.ProductListingName.Contains("Windows 10", StringComparison.OrdinalIgnoreCase));
        var windows11 = windows.Count(row => row.ProductListingName.Contains("Windows 11", StringComparison.OrdinalIgnoreCase));
        var servers = windows.Count(row => row.ProductListingName.Contains("Windows Server", StringComparison.OrdinalIgnoreCase));

        var workbook = new MicrosoftLifecycleWorkbook(rows, windows.Length, windows10, windows11, servers);
        ValidateCoverage(workbook);
        return workbook;
    }

    public static void ValidateCoverage(MicrosoftLifecycleWorkbook workbook)
    {
        ArgumentNullException.ThrowIfNull(workbook);
        if (workbook.WindowsRecordCount == 0 ||
            workbook.Windows10RecordCount == 0 ||
            workbook.Windows11RecordCount == 0 ||
            workbook.WindowsServerRecordCount == 0)
            throw new InvalidDataException(
                "Microsoft export coverage is incomplete: Windows 10, Windows 11 and Windows Server records are all required. The active snapshot was not changed.");

        var hasCurrentWindows11Release = workbook.Records.Any(record =>
            record.ProductListingName.Contains("Windows 11", StringComparison.OrdinalIgnoreCase) &&
            IsWindowsReleaseAtLeast25H2(record.Release + " " + record.ProductListingName));
        if (!hasCurrentWindows11Release)
            throw new InvalidDataException(
                "Microsoft export coverage is stale: no Windows 11 25H2-or-later release was found. The active snapshot was not changed.");

        var hasWindows10FinalRelease = workbook.Records.Any(record =>
            record.ProductListingName.Contains("Windows 10", StringComparison.OrdinalIgnoreCase) &&
            (record.Release.Contains("22H2", StringComparison.OrdinalIgnoreCase) ||
             record.ProductListingName.Contains("22H2", StringComparison.OrdinalIgnoreCase)));
        if (!hasWindows10FinalRelease)
            throw new InvalidDataException(
                "Microsoft export coverage is incomplete: the Windows 10 22H2 baseline is missing. The active snapshot was not changed.");

        var hasCurrentServer = workbook.Records.Any(record =>
            record.ProductListingName.Contains("Windows Server", StringComparison.OrdinalIgnoreCase) &&
            (record.ProductListingName.Contains("2025", StringComparison.OrdinalIgnoreCase) ||
             record.Release.Contains("2025", StringComparison.OrdinalIgnoreCase)));
        if (!hasCurrentServer)
            throw new InvalidDataException(
                "Microsoft export coverage is incomplete: Windows Server 2025 is missing. The active snapshot was not changed.");

        if (!workbook.Records.Any(record =>
                record.ProductListingName.Contains("Windows", StringComparison.OrdinalIgnoreCase) &&
                (record.StartDate.HasValue || record.MainstreamEndDate.HasValue ||
                 record.ExtendedEndDate.HasValue || record.RetirementDate.HasValue ||
                 record.ReleaseEndDate.HasValue)))
            throw new InvalidDataException("The Microsoft export contains no usable Windows lifecycle dates.");
    }

    private static bool IsWindowsReleaseAtLeast25H2(string value)
    {
        var match = Regex.Match(value, @"(?<!\d)(?<year>\d{2})H(?<half>[12])(?!\d)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (!match.Success)
            return false;

        var year = int.Parse(match.Groups["year"].Value, CultureInfo.InvariantCulture);
        var half = int.Parse(match.Groups["half"].Value, CultureInfo.InvariantCulture);
        return year > 25 || year == 25 && half >= 2;
    }

    private static Dictionary<string, int> ReadHeaders(IExcelDataReader reader)
    {
        var headerRowFound = false;
        var headers = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        while (reader.Read())
        {
            headers.Clear();
            for (var column = 0; column < reader.FieldCount; column++)
            {
                var name = Convert.ToString(reader.GetValue(column), CultureInfo.InvariantCulture)?.Trim();
                if (!string.IsNullOrWhiteSpace(name))
                    headers[name] = column;
            }

            if (headers.ContainsKey("Product Listing Name"))
            {
                headerRowFound = true;
                break;
            }
        }

        if (!headerRowFound)
            throw new InvalidDataException("The Microsoft lifecycle workbook is missing the expected header row.");

        var missing = RequiredHeaders.Where(name => !headers.ContainsKey(name)).ToArray();
        if (missing.Length > 0)
            throw new InvalidDataException("The Microsoft lifecycle workbook is missing required columns: " + string.Join(", ", missing));

        if (!headers.ContainsKey("DocsUrl") && !headers.ContainsKey("Docs Url"))
            throw new InvalidDataException("The Microsoft lifecycle workbook is missing the DocsUrl column.");

        return headers;
    }

    private static string GetText(IExcelDataReader reader, IReadOnlyDictionary<string, int> headers, params string[] names)
    {
        foreach (var name in names)
        {
            if (headers.TryGetValue(name, out var index))
                return Convert.ToString(reader.GetValue(index), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
        }
        return string.Empty;
    }

    private static DateOnly? GetDate(
        IExcelDataReader reader, IReadOnlyDictionary<string, int> headers, string name, int rowNumber)
    {
        if (!headers.TryGetValue(name, out var index))
            return null;

        var value = reader.GetValue(index);
        if (value is null || value is DBNull)
            return null;
        if (value is DateTime dateTime)
            return DateOnly.FromDateTime(dateTime);
        if (value is DateTimeOffset dateTimeOffset)
            return DateOnly.FromDateTime(dateTimeOffset.UtcDateTime);
        if (value is double serial)
        {
            try { return DateOnly.FromDateTime(DateTime.FromOADate(serial)); }
            catch (ArgumentException ex) { throw new InvalidDataException($"Invalid Excel date in '{name}' at source row {rowNumber + 1}.", ex); }
        }

        var text = Convert.ToString(value, CultureInfo.InvariantCulture)?.Trim();
        if (string.IsNullOrEmpty(text))
            return null;
        if (DateOnly.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
            return parsed;
        if (DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsedDateTime))
            return DateOnly.FromDateTime(parsedDateTime);

        throw new InvalidDataException($"Invalid date '{text}' in '{name}' at source row {rowNumber + 1}.");
    }
}


internal static class XlsxArchiveSafetyValidator
{
    private const long MaximumCompressedBytes = 25L * 1024 * 1024;
    private const int MaximumEntryCount = 512;
    private const long MaximumExpandedBytes = 64L * 1024 * 1024;
    private const long MaximumEntryBytes = 32L * 1024 * 1024;

    public static void Validate(Stream stream)
    {
        if (!stream.CanSeek)
            throw new InvalidDataException("The XLSX workbook stream must be seekable for bounded archive validation.");

        if (stream.Length > MaximumCompressedBytes)
            throw new InvalidDataException("The XLSX archive exceeds the 25 MiB compressed-size safety limit.");

        stream.Position = 0;
        try
        {
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            if (archive.Entries.Count == 0 || archive.Entries.Count > MaximumEntryCount)
                throw new InvalidDataException("The XLSX archive contains an unsafe number of ZIP entries.");

            long expandedBytes = 0;
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var hasContentTypes = false;
            var hasWorkbook = false;
            var buffer = new byte[81920];

            foreach (var entry in archive.Entries)
            {
                if (string.IsNullOrWhiteSpace(entry.FullName) || !names.Add(entry.FullName))
                    throw new InvalidDataException("The XLSX archive contains an empty or duplicate ZIP entry name.");

                if (entry.Length < 0 || entry.CompressedLength < 0 ||
                    entry.Length > MaximumEntryBytes ||
                    entry.Length > MaximumExpandedBytes - expandedBytes)
                    throw new InvalidDataException("The XLSX archive exceeds the expanded-size safety limits.");

                if (entry.Length > 0 && entry.CompressedLength == 0)
                    throw new InvalidDataException("The XLSX archive contains an invalid compressed entry.");

                long entryBytes = 0;
                using (var entryStream = entry.Open())
                {
                    while (true)
                    {
                        var read = entryStream.Read(buffer, 0, buffer.Length);
                        if (read == 0)
                            break;

                        if (read > MaximumEntryBytes - entryBytes ||
                            read > MaximumExpandedBytes - expandedBytes)
                            throw new InvalidDataException("The XLSX archive exceeds the expanded-size safety limits.");

                        entryBytes += read;
                        expandedBytes += read;
                    }
                }

                if (entryBytes != entry.Length)
                    throw new InvalidDataException("The XLSX archive contains an entry with an inconsistent expanded size.");

                hasContentTypes |= string.Equals(entry.FullName, "[Content_Types].xml", StringComparison.Ordinal);
                hasWorkbook |= string.Equals(entry.FullName, "xl/workbook.xml", StringComparison.Ordinal);
            }

            if (!hasContentTypes || !hasWorkbook)
                throw new InvalidDataException("The uploaded file is not a valid XLSX workbook package.");
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch (IOException ex)
        {
            throw new InvalidDataException("The XLSX archive could not be safely inspected.", ex);
        }
        finally
        {
            stream.Position = 0;
        }
    }
}
