using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackagePublisherPolicyRulesTests
{
    private const string AllowedThumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

    [Fact]
    public void Exact_thumbprint_and_package_extension_are_required()
    {
        var allowlist = new[]
        {
            new PublisherAllowlistEntry(AllowedThumbprint, [".msu", ".cab"])
        };
        var allowed = PackagePublisherPolicyRules.Evaluate(true, "0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567",
            ".MSU", allowlist);
        Assert.True(allowed.Accepted);

        Assert.False(PackagePublisherPolicyRules.Evaluate(true, AllowedThumbprint, ".exe", allowlist).Accepted);
        Assert.False(PackagePublisherPolicyRules.Evaluate(true,
            "1123456789ABCDEF0123456789ABCDEF01234567", ".msu", allowlist).Accepted);
    }

    [Fact]
    public void Operating_system_trust_without_a_bound_signer_never_satisfies_publisher_policy()
    {
        var allowlist = new[]
        {
            new PublisherAllowlistEntry(AllowedThumbprint, [".exe"])
        };

        // WinVerifyTrust can accept the embedded signature while signer identity
        // remains unavailable. Trust alone must never authorize a publisher.
        var result = PackagePublisherPolicyRules.Evaluate(
            operatingSystemTrustValid: true,
            signerThumbprint: null,
            packageExtension: ".exe",
            allowlist);

        Assert.False(result.Accepted);
        Assert.Equal("SignerThumbprintInvalid", result.Code);
    }

    [Fact]
    public void Invalid_windows_trust_or_empty_allowlist_fails_closed()
    {
        var allowlist = new[] { new PublisherAllowlistEntry(AllowedThumbprint, [".msi"]) };
        Assert.Equal("SignatureNotTrusted",
            PackagePublisherPolicyRules.Evaluate(false, AllowedThumbprint, ".msi", allowlist).Code);
        Assert.Equal("PublisherAllowlistEmpty",
            PackagePublisherPolicyRules.Evaluate(true, AllowedThumbprint, ".msi", Array.Empty<PublisherAllowlistEntry>()).Code);
    }

    [Theory]
    [InlineData("")]
    [InlineData("1234")]
    [InlineData("GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG")]
    public void Malformed_thumbprints_are_rejected(string thumbprint)
    {
        Assert.False(PackagePublisherPolicyRules.Evaluate(true, thumbprint, ".msu",
            [new PublisherAllowlistEntry(AllowedThumbprint, [".msu"])]).Accepted);
    }

    [Fact]
    public void Any_malformed_allowlist_entry_invalidates_the_policy()
    {
        var allowlist = new[]
        {
            new PublisherAllowlistEntry(AllowedThumbprint, [".msu"]),
            new PublisherAllowlistEntry("bad-thumbprint", [".exe"])
        };
        var result = PackagePublisherPolicyRules.Evaluate(true, AllowedThumbprint, ".msu", allowlist);
        Assert.False(result.Accepted);
        Assert.Equal("PublisherPolicyInvalid", result.Code);
    }

    [Fact]
    public void Wildcards_and_unsupported_extensions_are_not_accepted()
    {
        Assert.False(PackagePublisherPolicyRules.Evaluate(true, AllowedThumbprint, ".ps1",
            [new PublisherAllowlistEntry(AllowedThumbprint, ["*"])]).Accepted);
        Assert.Null(PackagePublisherPolicyRules.NormalizeThumbprint("*"));
    }
    [Fact]
    public void Sha256_thumbprints_are_supported_and_normalized()
    {
        const string sha256 = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        var result = PackagePublisherPolicyRules.Evaluate(true,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ".cab", [new PublisherAllowlistEntry(sha256, [".cab"])]);
        Assert.True(result.Accepted);
        Assert.Equal(sha256, PackagePublisherPolicyRules.NormalizeThumbprint(sha256.ToLowerInvariant()));
    }

    [Fact]
    public void Null_allowlist_and_blank_extension_fail_closed()
    {
        Assert.Equal("PublisherAllowlistEmpty",
            PackagePublisherPolicyRules.Evaluate(true, AllowedThumbprint, ".msu", null!).Code);
        Assert.Equal("PackageExtensionUnsupported",
            PackagePublisherPolicyRules.Evaluate(true, AllowedThumbprint, " ",
                [new PublisherAllowlistEntry(AllowedThumbprint, [".msu"])]).Code);
    }

    [Fact]
    public void Invalid_extension_inside_any_allowlist_entry_invalidates_policy()
    {
        var result = PackagePublisherPolicyRules.Evaluate(true, AllowedThumbprint, ".msu",
            [new PublisherAllowlistEntry(AllowedThumbprint, [".msu"]),
             new PublisherAllowlistEntry("1123456789ABCDEF0123456789ABCDEF01234567", [".ps1"])]);
        Assert.False(result.Accepted);
        Assert.Equal("PublisherPolicyInvalid", result.Code);
    }

}
