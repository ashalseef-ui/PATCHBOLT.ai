using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageSignerEvidenceIntegrityProtectorTests
{
    [Fact]
    public void Hmac_rejects_modified_payload_and_supports_retained_keys_during_rotation()
    {
        var oldKey = Convert.ToBase64String(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray());
        var newKey = Convert.ToBase64String(Enumerable.Range(33, 32).Select(value => (byte)value).ToArray());
        var original = new EnvironmentPackageSignerEvidenceIntegrityProtector(
            $"old-v1={oldKey}", "old-v1");
        const string payload = "{\"artifact\":\"abc\",\"signer\":\"def\"}";

        var mac = original.Protect(payload);
        Assert.NotNull(mac);
        Assert.True(original.Verify(mac!.KeyId, payload, mac.HmacSha256));
        Assert.False(original.Verify(mac.KeyId, payload + "tampered", mac.HmacSha256));

        var rotated = new EnvironmentPackageSignerEvidenceIntegrityProtector(
            $"old-v1={oldKey};new-v2={newKey}", "new-v2");
        Assert.True(rotated.IsReady);
        Assert.True(rotated.CanVerify("old-v1"));
        Assert.True(rotated.CanVerify("new-v2"));
        Assert.False(rotated.CanVerify("missing-v3"));
        Assert.True(rotated.Verify(mac.KeyId, payload, mac.HmacSha256));

        var newMac = rotated.Protect(payload);
        Assert.NotNull(newMac);
        Assert.Equal("new-v2", newMac!.KeyId);
        Assert.True(rotated.Verify(newMac.KeyId, payload, newMac.HmacSha256));
    }

    [Fact]
    public void Invalid_key_size_is_rejected()
    {
        var shortKey = Convert.ToBase64String(new byte[16]);
        Assert.Throws<InvalidOperationException>(() =>
            new EnvironmentPackageSignerEvidenceIntegrityProtector($"test={shortKey}", "test"));
    }

    [Fact]
    public void Missing_active_key_leaves_protector_not_ready()
    {
        var protector = new EnvironmentPackageSignerEvidenceIntegrityProtector(null, null);
        Assert.False(protector.IsReady);
        Assert.Null(protector.Protect("evidence"));
    }
}
