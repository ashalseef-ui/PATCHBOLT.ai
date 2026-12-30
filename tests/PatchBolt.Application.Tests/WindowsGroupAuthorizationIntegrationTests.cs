using System.Security.Principal;
using Microsoft.AspNetCore.Authorization;
using PatchBolt.Application;
using PatchBolt.Web;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class WindowsGroupAuthorizationIntegrationTests
{
    [Fact]
    public async Task Current_windows_token_group_can_satisfy_configured_role_and_inherited_viewer()
    {
        Assert.True(OperatingSystem.IsWindows(), "This integration test requires a Windows runner.");
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        var groupSid = identity.Groups?
            .Select(group => group.Translate(typeof(SecurityIdentifier)).Value)
            .FirstOrDefault(sid => !string.IsNullOrWhiteSpace(sid));
        Assert.False(string.IsNullOrWhiteSpace(groupSid));

        var groups = new TestGroups(new Dictionary<string, IReadOnlyList<string>>
        {
            [PatchBoltRoles.Operator] = [groupSid!]
        });
        var handler = new DomainGroupAuthorizationHandler(groups);

        var operatorContext = new AuthorizationHandlerContext(
            [new DomainGroupRequirement(PatchBoltRoles.Operator)], principal, null);
        await handler.HandleAsync(operatorContext);
        Assert.True(operatorContext.HasSucceeded);

        var viewerContext = new AuthorizationHandlerContext(
            [new DomainGroupRequirement(PatchBoltRoles.Viewer)], principal, null);
        await handler.HandleAsync(viewerContext);
        Assert.True(viewerContext.HasSucceeded);
    }

    [Fact]
    public async Task Empty_or_unmapped_windows_group_configuration_denies_role()
    {
        Assert.True(OperatingSystem.IsWindows(), "This integration test requires a Windows runner.");
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        var handler = new DomainGroupAuthorizationHandler(new TestGroups(
            new Dictionary<string, IReadOnlyList<string>>()));

        var context = new AuthorizationHandlerContext(
            [new DomainGroupRequirement(PatchBoltRoles.Administrator)], principal, null);
        await handler.HandleAsync(context);
        Assert.False(context.HasSucceeded);
    }

    private sealed class TestGroups(IReadOnlyDictionary<string, IReadOnlyList<string>> values)
        : IConfigurationGroups
    {
        public IReadOnlyList<string> GetGroups(string role) =>
            values.TryGetValue(role, out var groups) ? groups : [];
    }
}
