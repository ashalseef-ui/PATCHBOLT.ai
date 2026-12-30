using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class HardwareIdentityRulesTests
{
    [Theory]
    [InlineData("11111111-2222-3333-4444-555555555555", "11111111-2222-3333-4444-555555555555")]
    [InlineData("{11111111-2222-3333-4444-555555555555}", "11111111-2222-3333-4444-555555555555")]
    [InlineData("11111111222233334444555555555555", "11111111-2222-3333-4444-555555555555")]
    public void Valid_hardware_uuid_is_normalized(string value, string expected) =>
        Assert.Equal(expected, HardwareIdentityRules.NormalizeHardwareUuid(value));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-guid")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")]
    [InlineData("03000200-0400-0500-0006-000700080009")]
    public void Dummy_or_invalid_hardware_uuid_is_rejected(string? value) =>
        Assert.Null(HardwareIdentityRules.NormalizeHardwareUuid(value));

    [Fact]
    public void Machine_guid_is_normalized_separately_from_hardware_uuid()
    {
        const string machineGuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        Assert.Equal(machineGuid, HardwareIdentityRules.NormalizeMachineGuid(machineGuid));
        Assert.Null(HardwareIdentityRules.NormalizeMachineGuid("00000000-0000-0000-0000-000000000000"));
    }
}
