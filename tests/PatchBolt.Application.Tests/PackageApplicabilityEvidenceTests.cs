using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageApplicabilityEvidenceTests
{
    private const string Hash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Update = "11111111-1111-1111-1111-111111111111:7";
    private static readonly DateTimeOffset Now = new(2027, 1, 2, 12, 0, 0, TimeSpan.Zero);
    private static readonly EndpointApplicabilityProfile Endpoint =
        new("Windows 11", "Enterprise", "x64", "26100");

    [Fact]
    public void Signed_evidence_validates_exact_source_package_update_and_profile()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signed, trust, document) = Sign(key);
        var result = PackageApplicabilityEvidenceValidator.Validate(
            signed, trust, Hash, Update, Now, TimeSpan.FromHours(24));

        Assert.True(result.Valid);
        Assert.Equal("Validated", result.Code);
        Assert.Equal(document.EvidenceId, result.Evidence!.EvidenceId);
        Assert.Equal(PackageApplicabilityStatus.Applicable,
            PackageApplicabilityRules.Evaluate(Endpoint, Hash, Update, result.Evidence, Now,
                TimeSpan.FromHours(24)).Status);
    }

    [Fact]
    public void Package_hash_mismatch_is_blocked()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signed, trust, _) = Sign(key);
        var result = PackageApplicabilityEvidenceValidator.Validate(
            signed, trust, new string('B', 64), Update, Now, TimeSpan.FromHours(24));
        Assert.Equal("PackageEvidenceMismatch", result.Code);
        Assert.False(result.Valid);
    }

    [Fact]
    public void Update_identity_mismatch_is_blocked()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signed, trust, _) = Sign(key);
        var result = PackageApplicabilityEvidenceValidator.Validate(
            signed, trust, Hash, "22222222-2222-2222-2222-222222222222:3", Now, TimeSpan.FromHours(24));
        Assert.Equal("UpdateIdentityMismatch", result.Code);
    }

    [Theory]
    [InlineData("WindowsProductMismatch", "Windows 10", "Enterprise", "x64", "26100")]
    [InlineData("WindowsEditionMismatch", "Windows 11", "Pro", "x64", "26100")]
    [InlineData("ArchitectureMismatch", "Windows 11", "Enterprise", "arm64", "26100")]
    [InlineData("WindowsBuildOutOfRange", "Windows 11", "Enterprise", "x64", "19045")]
    public void Product_edition_architecture_and_build_mismatches_are_not_applicable(
        string code, string product, string edition, string architecture, string build)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signed, trust, _) = Sign(key);
        var validation = PackageApplicabilityEvidenceValidator.Validate(
            signed, trust, Hash, Update, Now, TimeSpan.FromHours(24));
        Assert.True(validation.Valid);
        var assessment = PackageApplicabilityRules.Evaluate(
            new EndpointApplicabilityProfile(product, edition, architecture, build),
            Hash, Update, validation.Evidence, Now, TimeSpan.FromHours(24));
        Assert.Equal(PackageApplicabilityStatus.NotApplicable, assessment.Status);
        Assert.Equal(code, assessment.Code);
    }

    [Fact]
    public void Stale_and_future_dated_evidence_are_blocked()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (stale, trust, _) = Sign(key, retrieved: Now.AddDays(-2), expires: Now.AddDays(-1));
        Assert.Equal("ApplicabilityEvidenceStale",
            PackageApplicabilityEvidenceValidator.Validate(stale, trust, Hash, Update, Now,
                TimeSpan.FromHours(24)).Code);

        var (future, futureTrust, _) = Sign(key, retrieved: Now.AddMinutes(10), expires: Now.AddHours(2));
        Assert.Equal("ApplicabilityEvidenceTimestampInvalid",
            PackageApplicabilityEvidenceValidator.Validate(future, futureTrust, Hash, Update, Now,
                TimeSpan.FromHours(24)).Code);
    }

    [Fact]
    public void Invalid_source_identity_provenance_and_signature_are_blocked()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signed, trust, _) = Sign(key);
        Assert.Equal("ApplicabilityEvidenceProvenanceInvalid",
            PackageApplicabilityEvidenceValidator.Validate(
                signed with { RetrievedFrom = "https://attacker.example.test/v1/evidence" },
                trust, Hash, Update, Now, TimeSpan.FromHours(24)).Code);
        Assert.Equal("ApplicabilityEvidenceKeyUntrusted",
            PackageApplicabilityEvidenceValidator.Validate(
                signed with { KeyId = "untrusted-key" }, trust, Hash, Update, Now,
                TimeSpan.FromHours(24)).Code);
        var wrongSource = Sign(key, sourceId: "unregistered-source");
        Assert.Equal("ApplicabilityEvidenceSchemaInvalid",
            PackageApplicabilityEvidenceValidator.Validate(
                wrongSource.Signed, trust, Hash, Update, Now, TimeSpan.FromHours(24)).Code);
        var wrongReference = Sign(key, sourceReference: "https://attacker.example.test/metadata");
        Assert.Equal("ApplicabilityEvidenceSchemaInvalid",
            PackageApplicabilityEvidenceValidator.Validate(
                wrongReference.Signed, trust, Hash, Update, Now, TimeSpan.FromHours(24)).Code);
        Assert.Equal("ApplicabilityEvidenceSignatureInvalid",
            PackageApplicabilityEvidenceValidator.Validate(
                signed with { SignatureBase64 = Convert.ToBase64String(new byte[64]) },
                trust, Hash, Update, Now, TimeSpan.FromHours(24)).Code);
    }

    [Fact]
    public void Source_uri_prefix_requires_a_path_segment_boundary()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var fixture = Sign(key, sourceReference: "https://updates.example.test/v1evil/metadata");
        var trust = fixture.Trust with { SourceUriPrefix = "https://updates.example.test/v1" };
        var result = PackageApplicabilityEvidenceValidator.Validate(
            fixture.Signed, trust, Hash, Update, Now, TimeSpan.FromHours(24));
        Assert.Equal("ApplicabilityEvidenceSchemaInvalid", result.Code);

        using var client = new HttpClient();
        Assert.Throws<ArgumentException>(() =>
            new SignedJsonPackageApplicabilityEvidenceProvider(
                client, "https://updates.example.test/v1evil/evidence",
                "https://updates.example.test/v1"));
    }

    [Fact]
    public void Missing_evidence_and_non_exact_update_identity_are_blocked()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signed, trust, _) = Sign(key);
        Assert.Equal("ApplicabilityEvidenceMissing",
            PackageApplicabilityEvidenceValidator.Validate(null, trust, Hash, Update, Now,
                TimeSpan.FromHours(24)).Code);
        Assert.Equal("ApplicabilityEvidenceRequestInvalid",
            PackageApplicabilityEvidenceValidator.Validate(signed, trust, Hash, "KB5070001", Now,
                TimeSpan.FromHours(24)).Code);
        Assert.False(UpdateIdentityRules.IsValid("KB5070001"));
    }

    [Fact]
    public async Task Persisted_evidence_is_append_only_and_hmac_detects_database_tampering()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var (signed, trust, document) = Sign(key);
            var validation = PackageApplicabilityEvidenceValidator.Validate(
                signed, trust, Hash, Update, Now, TimeSpan.FromHours(24));
            var store = new SqlitePackageApplicabilityEvidenceStore(path, Enumerable.Repeat((byte)0x5A, 32).ToArray());
            await store.AppendAsync(document, signed, validation.PayloadSha256!, CancellationToken.None);
            Assert.NotNull(await store.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None));

            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString()))
            {
                await connection.OpenAsync();
                await using var update = connection.CreateCommand();
                update.CommandText = "UPDATE package_applicability_evidence SET payload_base64 = 'AAAA';";
                await Assert.ThrowsAsync<SqliteException>(() => update.ExecuteNonQueryAsync());
                await using var delete = connection.CreateCommand();
                delete.CommandText = "DELETE FROM package_applicability_evidence;";
                await Assert.ThrowsAsync<SqliteException>(() => delete.ExecuteNonQueryAsync());
                await using var drop = connection.CreateCommand();
                drop.CommandText = """
                    DROP TRIGGER trg_package_applicability_evidence_no_update;
                    UPDATE package_applicability_evidence SET payload_base64 = 'AAAA';
                    """;
                await drop.ExecuteNonQueryAsync();
            }
            await Assert.ThrowsAsync<CryptographicException>(() =>
                store.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None));
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public async Task Hmac_key_rotation_keeps_old_evidence_verifiable_and_uses_new_active_key()
    {
        var path = NewDatabasePath();
        using var sourceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var oldKey = Enumerable.Repeat((byte)0x41, 32).ToArray();
        var newKey = Enumerable.Repeat((byte)0x52, 32).ToArray();
        try
        {
            var first = Sign(sourceKey, evidenceId: Guid.NewGuid().ToString("N"),
                retrieved: Now.AddHours(-1), expires: Now.AddHours(12));
            var firstValidation = PackageApplicabilityEvidenceValidator.Validate(
                first.Signed, first.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            var oldStore = new SqlitePackageApplicabilityEvidenceStore(path, oldKey);
            await oldStore.AppendAsync(first.Document, first.Signed, firstValidation.PayloadSha256!, CancellationToken.None);

            // During rotation retain the previous legacy key for reads and select
            // the new key for every new append.
            var rotatedProtector = new EnvironmentPackageApplicabilityEvidenceIntegrityProtector(
                "legacy=" + Convert.ToBase64String(oldKey) + ";rotated-v2=" + Convert.ToBase64String(newKey),
                "rotated-v2");
            var rotatedStore = new SqlitePackageApplicabilityEvidenceStore(path, rotatedProtector);
            Assert.Equal(first.Document.EvidenceId,
                (await rotatedStore.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None))!.EvidenceId);

            var second = Sign(sourceKey, evidenceId: Guid.NewGuid().ToString("N"),
                retrieved: Now.AddMinutes(-20), expires: Now.AddHours(12));
            var secondValidation = PackageApplicabilityEvidenceValidator.Validate(
                second.Signed, second.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            await rotatedStore.AppendAsync(second.Document, second.Signed, secondValidation.PayloadSha256!, CancellationToken.None);
            Assert.Equal(second.Document.EvidenceId,
                (await rotatedStore.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None))!.EvidenceId);

            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT record_hmac FROM package_applicability_evidence WHERE evidence_id = $id;";
            command.Parameters.AddWithValue("$id", second.Document.EvidenceId);
            var storedMac = (string)(await command.ExecuteScalarAsync())!;
            var canonicalPayload = string.Join("\n",
                second.Document.EvidenceId,
                second.Document.PackageSha256.ToLowerInvariant(),
                UpdateIdentityRules.Normalize(second.Document.UpdateIdentity),
                second.Signed.KeyId,
                second.Signed.PayloadBase64,
                second.Signed.SignatureBase64,
                second.Signed.RetrievedFrom,
                secondValidation.PayloadSha256!,
                second.Document.RetrievedUtc.ToUniversalTime().ToString("O"),
                second.Document.ExpiresUtc.ToUniversalTime().ToString("O"));
            var expectedMac = Convert.ToHexString(HMACSHA256.HashData(
                newKey, Encoding.UTF8.GetBytes(canonicalPayload))).ToLowerInvariant();
            Assert.Equal(64, storedMac.Length);
            Assert.Equal(expectedMac, storedMac);

            var missingOldKeyProtector = new EnvironmentPackageApplicabilityEvidenceIntegrityProtector(
                "rotated-v2=" + Convert.ToBase64String(newKey), "rotated-v2");
            var missingOldKeyStore = new SqlitePackageApplicabilityEvidenceStore(path, missingOldKeyProtector);
            await Assert.ThrowsAsync<CryptographicException>(() =>
                missingOldKeyStore.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None));
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public void Hmac_key_ring_rejects_invalid_or_ambiguous_configuration()
    {
        var key = Convert.ToBase64String(Enumerable.Repeat((byte)0x63, 32).ToArray());
        Assert.Throws<InvalidOperationException>(() =>
            new EnvironmentPackageApplicabilityEvidenceIntegrityProtector("old=" + key, "missing"));
        Assert.Throws<InvalidOperationException>(() =>
            new EnvironmentPackageApplicabilityEvidenceIntegrityProtector("same=" + key + ";same=" + key, "same"));
        Assert.Throws<InvalidOperationException>(() =>
            new EnvironmentPackageApplicabilityEvidenceIntegrityProtector("short=" + Convert.ToBase64String(new byte[16]), "short"));
    }

    [Fact]
    public async Task Conflicting_signed_history_is_blocked_instead_of_silently_replaced()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var store = new SqlitePackageApplicabilityEvidenceStore(path, Enumerable.Repeat((byte)0x3C, 32).ToArray());
            var first = Sign(key);
            var second = Sign(key, maxBuild: 26000, evidenceId: Guid.NewGuid().ToString("N"),
                retrieved: Now.AddMinutes(-5), expires: Now.AddHours(2));
            var v1 = PackageApplicabilityEvidenceValidator.Validate(first.Signed, first.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            var v2 = PackageApplicabilityEvidenceValidator.Validate(second.Signed, second.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            await store.AppendAsync(first.Document, first.Signed, v1.PayloadSha256!, CancellationToken.None);
            await store.AppendAsync(second.Document, second.Signed, v2.PayloadSha256!, CancellationToken.None);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                store.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None));
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public async Task Different_endpoint_profiles_keep_separate_signed_applicability_records()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var store = new SqlitePackageApplicabilityEvidenceStore(path, Enumerable.Repeat((byte)0x6C, 32).ToArray());
            var windows11 = Sign(key);
            var windows10 = Sign(key, product: "Windows 10", evidenceId: Guid.NewGuid().ToString("N"),
                retrieved: Now.AddMinutes(-5), expires: Now.AddHours(2));
            var v1 = PackageApplicabilityEvidenceValidator.Validate(windows11.Signed, windows11.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            var v2 = PackageApplicabilityEvidenceValidator.Validate(windows10.Signed, windows10.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            await store.AppendAsync(windows11.Document, windows11.Signed, v1.PayloadSha256!, CancellationToken.None);
            await store.AppendAsync(windows10.Document, windows10.Signed, v2.PayloadSha256!, CancellationToken.None);
            Assert.Equal(windows11.Document.EvidenceId,
                (await store.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None))!.EvidenceId);
            Assert.Equal(windows10.Document.EvidenceId,
                (await store.GetLatestAsync(Hash, Update, Endpoint with { WindowsProduct = "Windows 10" },
                    CancellationToken.None))!.EvidenceId);
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public async Task Changed_applicability_claims_require_signed_explicit_supersession()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var store = new SqlitePackageApplicabilityEvidenceStore(path, Enumerable.Repeat((byte)0x4D, 32).ToArray());
            var first = Sign(key);
            var second = Sign(key, maxBuild: 26000, evidenceId: Guid.NewGuid().ToString("N"),
                retrieved: Now.AddMinutes(-5), expires: Now.AddHours(2),
                supersedesEvidenceId: first.Document.EvidenceId);
            var v1 = PackageApplicabilityEvidenceValidator.Validate(first.Signed, first.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            var v2 = PackageApplicabilityEvidenceValidator.Validate(second.Signed, second.Trust, Hash, Update, Now, TimeSpan.FromHours(24));
            await store.AppendAsync(first.Document, first.Signed, v1.PayloadSha256!, CancellationToken.None);
            await store.AppendAsync(second.Document, second.Signed, v2.PayloadSha256!, CancellationToken.None);
            var latest = await store.GetLatestAsync(Hash, Update, Endpoint, CancellationToken.None);
            Assert.Equal(second.Document.EvidenceId, latest!.EvidenceId);
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public async Task Deployment_service_persists_and_revalidates_signed_evidence()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var fixture = Sign(key);
            var provider = new FixedEvidenceProvider(fixture.Signed);
            var store = new SqlitePackageApplicabilityEvidenceStore(path, Enumerable.Repeat((byte)0x7B, 32).ToArray());
            var service = new PackageApplicabilityAssessmentService(provider, store, fixture.Trust);
            var first = await service.EvaluateAndPersistAsync(Hash, Update, Endpoint, Now, CancellationToken.None);
            Assert.Equal(PackageApplicabilityStatus.Applicable, first.Assessment.Status);
            Assert.NotNull(first.EvidenceId);

            var repeatedEndpoint = await service.EvaluateAndPersistAsync(Hash, Update,
                Endpoint with { Build = "26101" }, Now, CancellationToken.None);
            Assert.Equal(PackageApplicabilityStatus.Applicable, repeatedEndpoint.Assessment.Status);
            Assert.Equal(1, provider.CallCount);

            var revalidated = await service.RevalidateAsync(Hash, Update, Endpoint, Now, CancellationToken.None);
            Assert.Equal(PackageApplicabilityStatus.Applicable, revalidated.Assessment.Status);

            var wrongEndpoint = Endpoint with { Build = "19045" };
            var mismatch = await service.RevalidateAsync(Hash, Update, wrongEndpoint, Now, CancellationToken.None);
            Assert.Equal("WindowsBuildOutOfRange", mismatch.Assessment.Code);
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public async Task Service_returns_not_applicable_for_signed_package_or_update_mismatch()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var wrongPackage = Sign(key, packageSha256: new string('B', 64));
            var store = new SqlitePackageApplicabilityEvidenceStore(path, Enumerable.Repeat((byte)0x1F, 32).ToArray());
            var packageService = new PackageApplicabilityAssessmentService(
                new FixedEvidenceProvider(wrongPackage.Signed), store, wrongPackage.Trust);
            var packageResult = await packageService.EvaluateAndPersistAsync(Hash, Update, Endpoint, Now, CancellationToken.None);
            Assert.Equal(PackageApplicabilityStatus.NotApplicable, packageResult.Assessment.Status);
            Assert.Equal("PackageEvidenceMismatch", packageResult.Assessment.Code);

            var wrongUpdate = Sign(key, updateIdentity: "22222222-2222-2222-2222-222222222222:2");
            var updateService = new PackageApplicabilityAssessmentService(
                new FixedEvidenceProvider(wrongUpdate.Signed), store, wrongUpdate.Trust);
            var updateResult = await updateService.EvaluateAndPersistAsync(Hash, Update, Endpoint, Now, CancellationToken.None);
            Assert.Equal(PackageApplicabilityStatus.NotApplicable, updateResult.Assessment.Status);
            Assert.Equal("UpdateIdentityMismatch", updateResult.Assessment.Code);
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public async Task Missing_provider_and_ambiguous_profile_do_not_become_applicable()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var fixture = Sign(key);
            var store = new SqlitePackageApplicabilityEvidenceStore(path, Enumerable.Repeat((byte)0x2A, 32).ToArray());
            var service = new PackageApplicabilityAssessmentService(new FixedEvidenceProvider(null), store, fixture.Trust);
            var missing = await service.EvaluateAndPersistAsync(Hash, Update, Endpoint, Now, CancellationToken.None);
            Assert.Equal("ApplicabilityEvidenceMissing", missing.Assessment.Code);

            var provider = new PackageApplicabilityAssessmentService(new FixedEvidenceProvider(fixture.Signed), store, fixture.Trust);
            var unknown = await provider.EvaluateAndPersistAsync(Hash, Update,
                Endpoint with { Edition = "Unknown" }, Now, CancellationToken.None);
            Assert.Equal("EndpointProfileIncomplete", unknown.Assessment.Code);
        }
        finally { DeleteDatabase(path); }
    }

    [Fact]
    public async Task Invalid_provider_response_is_reported_as_provider_failure_not_history_conflict()
    {
        var path = NewDatabasePath();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var fixture = Sign(key);
            var store = new SqlitePackageApplicabilityEvidenceStore(
                path, Enumerable.Repeat((byte)0x31, 32).ToArray());
            var service = new PackageApplicabilityAssessmentService(
                new InvalidEvidenceProvider(), store, fixture.Trust);

            var result = await service.EvaluateAndPersistAsync(
                Hash, Update, Endpoint, Now, CancellationToken.None);

            Assert.Equal("ApplicabilityEvidenceProviderMalformed", result.Assessment.Code);
            Assert.Equal(PackageApplicabilityStatus.Blocked, result.Assessment.Status);
        }
        finally { DeleteDatabase(path); }
    }

    private static (SignedPackageApplicabilityEvidence Signed, PackageApplicabilitySourceTrust Trust,
        PackageApplicabilityEvidenceDocument Document) Sign(
        ECDsa key, string product = "Windows 11", string edition = "Enterprise",
        string architecture = "x64", int minBuild = 22000, int maxBuild = 27999,
        DateTimeOffset? retrieved = null, DateTimeOffset? expires = null, string? evidenceId = null,
        string sourceId = "fixture-source",
        string sourceReference = "https://updates.example.test/v1/metadata/" + Update,
        string? supersedesEvidenceId = null, string packageSha256 = Hash,
        string updateIdentity = Update)
    {
        var retrievedUtc = retrieved ?? Now.AddHours(-1);
        var document = new PackageApplicabilityEvidenceDocument(
            1, evidenceId ?? Guid.NewGuid().ToString("N"), sourceId,
            sourceReference,
            packageSha256, updateIdentity, product, edition, architecture, minBuild, maxBuild,
            retrievedUtc, expires ?? retrievedUtc.AddHours(12), supersedesEvidenceId);
        var payload = JsonSerializer.SerializeToUtf8Bytes(document);
        var signature = key.SignData(payload, HashAlgorithmName.SHA256);
        var signed = new SignedPackageApplicabilityEvidence(
            "fixture-key", Convert.ToBase64String(payload), Convert.ToBase64String(signature),
            "https://updates.example.test/v1/evidence");
        var trust = new PackageApplicabilitySourceTrust(
            "fixture-source", "https://updates.example.test/v1/", "fixture-key",
            Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
        return (signed, trust, document);
    }

    private sealed class InvalidEvidenceProvider : IPackageApplicabilityEvidenceProvider
    {
        public Task<SignedPackageApplicabilityEvidence?> GetEvidenceAsync(
            PackageApplicabilityEvidenceRequest request, CancellationToken cancellationToken) =>
            throw new InvalidDataException("Response URI escaped the configured source prefix.");
    }

    private sealed class FixedEvidenceProvider(SignedPackageApplicabilityEvidence? evidence)
        : IPackageApplicabilityEvidenceProvider
    {
        public int CallCount { get; private set; }
        public Task<SignedPackageApplicabilityEvidence?> GetEvidenceAsync(
            PackageApplicabilityEvidenceRequest request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(evidence);
        }
    }

    private static string NewDatabasePath() =>
        Path.Combine(Path.GetTempPath(), "patchbolt-applicability-" + Guid.NewGuid().ToString("N") + ".db");

    private static void DeleteDatabase(string path)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
        SqliteConnection.ClearPool(connection);
        foreach (var suffix in new[] { "", "-wal", "-shm" })
            try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
            catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
