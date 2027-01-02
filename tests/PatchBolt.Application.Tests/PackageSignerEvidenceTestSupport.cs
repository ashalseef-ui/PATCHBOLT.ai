using PatchBolt.Application;
using PatchBolt.Infrastructure;

namespace PatchBolt.Application.Tests;

internal static class PackageSignerEvidenceTestSupport
{
    private static readonly string TestKeySet =
        "test-v1=" + Convert.ToBase64String(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray());

    public static IPackageSignerEvidenceIntegrityProtector CreateProtector() =>
        new EnvironmentPackageSignerEvidenceIntegrityProtector(TestKeySet, "test-v1");
}
