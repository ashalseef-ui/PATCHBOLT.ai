using System.Security.Cryptography;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Orchestrates source retrieval, signature/provenance validation, append-only
/// persistence and the existing deterministic applicability rules.
/// </summary>
public sealed class PackageApplicabilityAssessmentService : IPackageApplicabilityAssessmentService
{
    private readonly IPackageApplicabilityEvidenceProvider _provider;
    private readonly IPackageApplicabilityEvidenceStore _store;
    private readonly PackageApplicabilitySourceTrust _trust;
    private readonly TimeSpan _maximumAge;

    public PackageApplicabilityAssessmentService(
        IPackageApplicabilityEvidenceProvider provider,
        IPackageApplicabilityEvidenceStore store,
        PackageApplicabilitySourceTrust trust,
        TimeSpan? maximumAge = null)
    {
        _provider = provider ?? throw new ArgumentNullException(nameof(provider));
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _trust = trust ?? throw new ArgumentNullException(nameof(trust));
        _maximumAge = maximumAge ?? TimeSpan.FromHours(24);
        if (_maximumAge <= TimeSpan.Zero || _maximumAge > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(maximumAge));
    }

    public async Task<PackageApplicabilityEvaluation> EvaluateAndPersistAsync(
        string packageSha256, string updateIdentity, EndpointApplicabilityProfile endpoint,
        DateTimeOffset nowUtc, CancellationToken cancellationToken)
    {
        if (!UpdateIdentityRules.IsValid(updateIdentity))
            return Block("UpdateIdentityMissing", "An exact UpdateID GUID and revision are required.");
        var requestProfile = PackageApplicabilityRules.Evaluate(
            endpoint, packageSha256, updateIdentity, null, nowUtc, _maximumAge);
        if (requestProfile.Code != "ApplicabilityEvidenceMissing")
            return Block(requestProfile.Code, requestProfile.Explanation);
        var existing = await RevalidateAsync(packageSha256, updateIdentity, endpoint, nowUtc, cancellationToken);
        if (existing.EvidenceId is not null)
            return existing;
        if (existing.Assessment.Code is not ("ApplicabilityEvidenceMissing" or "ApplicabilityEvidenceStale" or
            "ApplicabilityEvidenceTimestampInvalid"))
            return existing;

        try
        {
            SignedPackageApplicabilityEvidence? signed;
            try
            {
                signed = await _provider.GetEvidenceAsync(
                    new PackageApplicabilityEvidenceRequest(packageSha256, UpdateIdentityRules.Normalize(updateIdentity), endpoint),
                    cancellationToken);
            }
            catch (InvalidDataException)
            {
                return Block("ApplicabilityEvidenceProviderMalformed",
                    "The configured source returned an invalid or out-of-bound evidence response.");
            }
            var validation = PackageApplicabilityEvidenceValidator.Validate(
                signed, _trust, packageSha256, updateIdentity, nowUtc, _maximumAge);
            if (!validation.Valid || validation.Document is null || validation.Evidence is null)
                return validation.Code is "PackageEvidenceMismatch" or "UpdateIdentityMismatch"
                    ? NotApplicable(validation.Code, validation.Explanation)
                    : Block(validation.Code, validation.Explanation);
            var assessment = PackageApplicabilityRules.Evaluate(
                endpoint, packageSha256, updateIdentity, validation.Evidence, nowUtc, _maximumAge);
            if (assessment.Status != PackageApplicabilityStatus.Applicable)
                return new PackageApplicabilityEvaluation(assessment, null, validation.PayloadSha256);
            await _store.AppendAsync(validation.Document, signed!, validation.PayloadSha256!, cancellationToken);
            var persisted = await _store.GetLatestAsync(packageSha256, updateIdentity, endpoint, cancellationToken);
            if (persisted is null || !string.Equals(persisted.EvidenceId, validation.Document.EvidenceId, StringComparison.Ordinal))
                return Block("PersistedApplicabilityEvidenceMissing", "The newly validated evidence was not retained as the current signed evidence.");
            return new PackageApplicabilityEvaluation(
                assessment, validation.Document.EvidenceId, validation.PayloadSha256);
        }
        catch (CryptographicException)
        {
            return Block("PersistedApplicabilityEvidenceTampered", "Applicability evidence failed its external-key integrity check.");
        }
        catch (InvalidDataException)
        {
            return Block("ApplicabilityEvidenceConflictOrMalformed", "Persisted or retrieved applicability evidence is conflicting or malformed.");
        }
        catch (System.Text.Json.JsonException)
        {
            return Block("ApplicabilityEvidenceProviderMalformed", "The configured source returned malformed signed evidence JSON.");
        }
        catch (FormatException)
        {
            return Block("ApplicabilityEvidenceProviderMalformed", "The configured source returned invalid evidence encoding.");
        }
        catch (HttpRequestException)
        {
            return Block("ApplicabilityEvidenceProviderUnavailable", "The configured signed evidence source could not be reached.");
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Block("ApplicabilityEvidenceProviderTimeout", "The configured evidence source timed out.");
        }
    }

    public async Task<PackageApplicabilityEvaluation> RevalidateAsync(
        string packageSha256, string updateIdentity, EndpointApplicabilityProfile endpoint,
        DateTimeOffset nowUtc, CancellationToken cancellationToken)
    {
        if (!UpdateIdentityRules.IsValid(updateIdentity))
            return Block("UpdateIdentityMissing", "An exact UpdateID GUID and revision are required.");
        var requestProfile = PackageApplicabilityRules.Evaluate(
            endpoint, packageSha256, updateIdentity, null, nowUtc, _maximumAge);
        if (requestProfile.Code != "ApplicabilityEvidenceMissing")
            return Block(requestProfile.Code, requestProfile.Explanation);
        try
        {
            var persisted = await _store.GetLatestAsync(packageSha256, updateIdentity, endpoint, cancellationToken);
            if (persisted is null)
                return Block("ApplicabilityEvidenceMissing", "No persisted signed applicability evidence exists for this exact package/update pair.");
            var signed = new SignedPackageApplicabilityEvidence(
                persisted.KeyId, persisted.PayloadBase64, persisted.SignatureBase64, persisted.RetrievedFrom);
            var validation = PackageApplicabilityEvidenceValidator.Validate(
                signed, _trust, packageSha256, updateIdentity, nowUtc, _maximumAge);
            if (!validation.Valid || validation.Document is null || validation.Evidence is null)
                return Block(validation.Code, validation.Explanation);
            if (!string.Equals(validation.Document.EvidenceId, persisted.EvidenceId, StringComparison.Ordinal) ||
                !string.Equals(validation.PayloadSha256, persisted.PayloadSha256, StringComparison.Ordinal))
                return Block("PersistedApplicabilityEvidenceBindingMismatch", "Persisted evidence identifiers or payload digest do not match the signed payload.");
            var assessment = PackageApplicabilityRules.Evaluate(
                endpoint, packageSha256, updateIdentity, validation.Evidence, nowUtc, _maximumAge);
            return new PackageApplicabilityEvaluation(assessment, persisted.EvidenceId, persisted.PayloadSha256);
        }
        catch (CryptographicException)
        {
            return Block("PersistedApplicabilityEvidenceTampered", "Persisted applicability evidence failed its external-key integrity check.");
        }
        catch (InvalidDataException)
        {
            return Block("PersistedApplicabilityEvidenceConflict", "Conflicting signed applicability records exist for this exact package/update pair.");
        }
    }

    private static PackageApplicabilityEvaluation Block(string code, string explanation) =>
        new(new PackageApplicabilityAssessment(PackageApplicabilityStatus.Blocked, code, explanation), null, null);

    private static PackageApplicabilityEvaluation NotApplicable(string code, string explanation) =>
        new(new PackageApplicabilityAssessment(PackageApplicabilityStatus.NotApplicable, code, explanation), null, null);
}
