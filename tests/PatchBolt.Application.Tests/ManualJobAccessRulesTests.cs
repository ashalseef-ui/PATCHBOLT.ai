using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class ManualJobAccessRulesTests
{
    [Theory]
    [InlineData("DOMAIN\\alice", "DOMAIN\\alice", false, true)]
    [InlineData("domain\\alice", "DOMAIN\\ALICE", false, true)]
    [InlineData("DOMAIN\\alice", "DOMAIN\\bob", false, false)]
    [InlineData("DOMAIN\\alice", "DOMAIN\\bob", true, true)]
    [InlineData("", "DOMAIN\\alice", false, false)]
    [InlineData("DOMAIN\\alice", "", false, false)]
    [InlineData("", "", true, true)]
    public void Job_access_is_limited_to_requester_or_administrator(
        string requestedBy, string actor, bool administrator, bool expected) =>
        Assert.Equal(expected, ManualJobAccessRules.CanAccess(requestedBy, actor, administrator));
}
