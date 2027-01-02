using System.IO.Compression;
using System.Text;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class XlsxArchiveSafetyTests
{
    [Fact]
    public void Reader_rejects_duplicate_zip_entry_names_before_workbook_parsing()
    {
        using var stream = CreateArchive(archive =>
        {
            AddEntry(archive, "[Content_Types].xml", "<Types />");
            AddEntry(archive, "xl/workbook.xml", "<workbook />");
            AddEntry(archive, "xl/workbook.xml", "<workbook />");
        });

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    [Theory]
    [InlineData("[Content_Types].xml")]
    [InlineData("xl/workbook.xml")]
    public void Reader_rejects_missing_required_xlsx_package_entry(string missingEntry)
    {
        using var stream = CreateArchive(archive =>
        {
            if (missingEntry != "[Content_Types].xml")
                AddEntry(archive, "[Content_Types].xml", "<Types />");
            if (missingEntry != "xl/workbook.xml")
                AddEntry(archive, "xl/workbook.xml", "<workbook />");
        });

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    [Fact]
    public void Reader_rejects_malformed_zip_before_workbook_parsing()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("this is not a ZIP archive"));

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    [Fact]
    public void Reader_rejects_total_expanded_size_over_archive_limit()
    {
        using var stream = CreateArchive(archive =>
        {
            AddEntry(archive, "[Content_Types].xml", "<Types />");
            AddEntry(archive, "xl/workbook.xml", "<workbook />");
            AddEntry(archive, "xl/part-a.xml", new string('a', 22 * 1024 * 1024));
            AddEntry(archive, "xl/part-b.xml", new string('b', 22 * 1024 * 1024));
            AddEntry(archive, "xl/part-c.xml", new string('c', 22 * 1024 * 1024));
        });

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    [Fact]
    public void Reader_rejects_inconsistent_uncompressed_size_metadata()
    {
        using var stream = CreateArchive(archive =>
        {
            AddEntry(archive, "[Content_Types].xml", "<Types />");
            AddEntry(archive, "xl/workbook.xml", "<workbook />");
            AddEntry(archive, "xl/metadata.xml", "metadata");
        });

        CorruptFirstCentralDirectoryUncompressedSize(stream, 1024);

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    [Fact]
    public void Reader_rejects_zero_compressed_size_for_nonempty_entry()
    {
        using var stream = CreateArchive(archive =>
        {
            AddEntry(archive, "[Content_Types].xml", "<Types />");
            AddEntry(archive, "xl/workbook.xml", "<workbook />");
        });

        CorruptFirstCentralDirectoryCompressedSize(stream, 0);

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    private static MemoryStream CreateArchive(Action<ZipArchive> populate)
    {
        var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
            populate(archive);
        stream.Position = 0;
        return stream;
    }

    private static void AddEntry(ZipArchive archive, string name, string content)
    {
        var entry = archive.CreateEntry(name, CompressionLevel.Optimal);
        using var entryStream = entry.Open();
        var bytes = Encoding.UTF8.GetBytes(content);
        entryStream.Write(bytes);
    }

    private static void CorruptFirstCentralDirectoryUncompressedSize(MemoryStream stream, uint value) =>
        CorruptCentralDirectorySize(stream, 24, value);

    private static void CorruptFirstCentralDirectoryCompressedSize(MemoryStream stream, uint value) =>
        CorruptCentralDirectorySize(stream, 20, value);

    private static void CorruptCentralDirectorySize(MemoryStream stream, int fieldOffset, uint value)
    {
        var bytes = stream.ToArray();
        var signature = new byte[] { 0x50, 0x4b, 0x01, 0x02 };
        var centralDirectoryOffset = -1;
        for (var index = 0; index <= bytes.Length - signature.Length; index++)
        {
            if (bytes[index] == signature[0] &&
                bytes[index + 1] == signature[1] &&
                bytes[index + 2] == signature[2] &&
                bytes[index + 3] == signature[3])
            {
                centralDirectoryOffset = index;
                break;
            }
        }

        Assert.True(centralDirectoryOffset >= 0, "ZIP central directory entry was not found.");
        BitConverter.GetBytes(value).CopyTo(bytes, centralDirectoryOffset + fieldOffset);
        stream.Position = 0;
        stream.Write(bytes);
        stream.SetLength(bytes.Length);
        stream.Position = 0;
    }
}
