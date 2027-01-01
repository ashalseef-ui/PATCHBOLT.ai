using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>Read-only inventory of package storage. It never repairs or deletes files.</summary>
public sealed class SqlitePackageRepositoryReconciler : IPackageRepositoryReconciler
{
    private const int MaximumEntries = 10000;
    private const int MaximumInspectedFiles = 10000;
    private const int MaximumInspectedDirectories = 10000;
    private static readonly TimeSpan RecentWindow = TimeSpan.FromHours(24);
    private readonly string _connectionString;
    private readonly string _root;

    public SqlitePackageRepositoryReconciler(string databasePath, string repositoryRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(repositoryRoot);
        _root = Path.GetFullPath(repositoryRoot);
        PackageStoragePathGuard.EnsureNoReparsePointInPath(_root);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadOnly,
            Cache = SqliteCacheMode.Shared, Pooling = false, DefaultTimeout = 10
        }.ToString();
    }

    public async Task<PackageRepositoryReconciliationReport> ReconcileAsync(CancellationToken cancellationToken)
    {
        PackageStoragePathGuard.EnsureNoReparsePointInPath(_root);
        var scanned = DateTimeOffset.UtcNow;
        var findings = new List<PackageRepositoryFinding>();
        var records = new Dictionary<string, (string Id, long Size, string Path)>(StringComparer.OrdinalIgnoreCase);
        var metadataBoundReached = false;
        await using (var connection = new SqliteConnection(_connectionString))
        {
            await connection.OpenAsync(cancellationToken);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT id, sha256, size_bytes, stored_relative_path FROM package_artifacts;";
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            var metadataRowsInspected = 0;
            while (await reader.ReadAsync(cancellationToken))
            {
                // Bound rows read, not only unique digests retained. Otherwise a
                // malformed/legacy database with repeated hashes could evade the
                // metadata workload limit while growing the findings collection.
                metadataRowsInspected++;
                if (metadataRowsInspected > MaximumInspectedFiles)
                {
                    metadataBoundReached = true;
                    break;
                }
                var id = reader.GetString(0);
                var hash = reader.GetString(1);
                var size = reader.GetInt64(2);
                var relative = reader.GetString(3);
                if (!records.TryAdd(hash, (id, size, relative)))
                    findings.Add(new("DuplicateMetadataHash", "", id, "Multiple metadata records reference the same digest.", null));
            }
        }

        var contentCount = 0;
        var stagingCount = 0;
        var complete = !metadataBoundReached;
        var inspectedFiles = 0;
        var inspectedDirectories = 0;
        var referenced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in records)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (findings.Count >= MaximumEntries) { complete = false; break; }
            if (entry.Key.Length != 64 || !entry.Key.All(Uri.IsHexDigit))
            {
                findings.Add(new("InvalidMetadataHash", "", entry.Value.Id, "Metadata contains an invalid SHA-256 value.", null));
                continue;
            }
            var expectedRelative = Path.Combine("sha256", entry.Key[..2], entry.Key).Replace('\\', '/');
            var stored = entry.Value.Path.Replace('\\', '/');
            if (!string.Equals(stored, expectedRelative, StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new("InvalidMetadataPath", stored, entry.Value.Id, "Metadata path does not match the content-addressed layout.", null));
                continue;
            }
            string full;
            try
            {
                full = SafePath(stored);
                referenced.Add(Path.GetFullPath(full));
                inspectedFiles++;
                if (inspectedFiles > MaximumInspectedFiles)
                {
                    complete = false;
                    break;
                }
                PackageStoragePathGuard.EnsureNoReparsePointInPath(full);
                if (!File.Exists(full))
                {
                    findings.Add(new("MissingContent", stored, entry.Value.Id, "Database record has no corresponding content file.", null));
                    continue;
                }
                var before = new FileInfo(full);
                var sizeBefore = before.Length;
                var modifiedBefore = before.LastWriteTimeUtc;
                await using var stream = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read,
                    1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
                var hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, cancellationToken));
                var sizeAfter = stream.Length;
                var after = new FileInfo(full);
                if (sizeBefore != sizeAfter || modifiedBefore != after.LastWriteTimeUtc)
                    findings.Add(new("ChangingContent", stored, entry.Value.Id, "File changed during reconciliation; result is indeterminate.", sizeAfter));
                else if (sizeAfter != entry.Value.Size || !string.Equals(hash, entry.Key, StringComparison.OrdinalIgnoreCase))
                    findings.Add(new("IntegrityMismatch", stored, entry.Value.Id, "Stored bytes do not match recorded size and SHA-256.", sizeAfter));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                findings.Add(new("AccessOrPathError", stored, entry.Value.Id, "Content could not be safely inspected: " + ex.GetType().Name, null));
            }
        }

        foreach (var (directoryName, isStaging) in new[] { (".staging", true), ("sha256", false) })
        {
            if (!complete) break;
            var directory = Path.Combine(_root, directoryName);
            try
            {
                PackageStoragePathGuard.EnsureNoReparsePointInPath(directory);
                if (!Directory.Exists(directory)) continue;
                var pending = new Stack<string>();
                pending.Push(directory);
                while (pending.Count > 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (++inspectedDirectories > MaximumInspectedDirectories)
                    {
                        complete = false;
                        if (findings.Count < MaximumEntries)
                            findings.Add(new("DirectoryScanLimitReached", directoryName, null,
                                "Directory inspection limit reached; the repository report is incomplete.", null));
                        break;
                    }
                    var current = pending.Pop();
                    PackageStoragePathGuard.EnsureNoReparsePointInPath(current);
                    foreach (var child in Directory.EnumerateDirectories(current))
                    {
                        PackageStoragePathGuard.EnsureNoReparsePointInPath(child);
                        pending.Push(child);
                    }
                    foreach (var file in Directory.EnumerateFiles(current))
                    {
                        inspectedFiles++;
                        if (inspectedFiles > MaximumInspectedFiles || findings.Count >= MaximumEntries)
                        { complete = false; break; }
                        PackageStoragePathGuard.EnsureNoReparsePointInPath(file);
                        var info = new FileInfo(file);
                        var relative = Path.GetRelativePath(_root, file).Replace('\\', '/');
                        if (isStaging)
                        {
                            stagingCount++;
                            var age = scanned - new DateTimeOffset(info.LastWriteTimeUtc, TimeSpan.Zero);
                            findings.Add(new(age > RecentWindow ? "StagingOlderThan24Hours" : "RecentStagingFile",
                                relative, null, age > RecentWindow
                                    ? "Older staging file; activity cannot be ruled out without an upload lease."
                                    : "Recent staging file may belong to an active upload.", info.Length));
                        }
                        else
                        {
                            contentCount++;
                            if (!referenced.Contains(Path.GetFullPath(file)))
                                findings.Add(new("OrphanedContent", relative, null,
                                    "Content file has no matching database reference; it was not adopted or changed.", info.Length));
                        }
                    }
                    if (!complete) break;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                complete = false;
                findings.Add(new("DirectoryScanError", directoryName, null,
                    "Directory could not be safely enumerated: " + ex.GetType().Name, null));
            }
        }

        long? availableFreeBytes = null;
        long? volumeCapacityBytes = null;
        try
        {
            var volumeRoot = Path.GetPathRoot(_root);
            if (!string.IsNullOrEmpty(volumeRoot))
            {
                var volume = new DriveInfo(volumeRoot);
                if (volume.IsReady)
                {
                    availableFreeBytes = volume.AvailableFreeSpace;
                    volumeCapacityBytes = volume.TotalSize;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            findings.Add(new("CapacityUnavailable", "", null,
                "Volume capacity could not be determined: " + ex.GetType().Name, null));
        }

        return new(scanned, records.Count, contentCount, stagingCount,
            availableFreeBytes, volumeCapacityBytes, complete, findings);
    }

    private string SafePath(string relative)
    {
        if (string.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative))
            throw new IOException("Stored path is not relative.");
        var full = Path.GetFullPath(Path.Combine(_root, relative));
        var prefix = _root.EndsWith(Path.DirectorySeparatorChar) ? _root : _root + Path.DirectorySeparatorChar;
        if (!full.StartsWith(prefix, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new IOException("Stored path escapes repository root.");
        return full;
    }
}
