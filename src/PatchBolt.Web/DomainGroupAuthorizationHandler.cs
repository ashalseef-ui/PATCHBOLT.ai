using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Configuration;
using System.Security.Principal;
using PatchBolt.Application;

namespace PatchBolt.Web;

public sealed class ConfigurationGroups(IConfiguration configuration) : IConfigurationGroups
{
    public IReadOnlyList<string> GetGroups(string role) =>
        configuration.GetSection($"Authorization:Groups:{role}").Get<string[]>() ?? [];
}

public interface IConfigurationGroups
{
    IReadOnlyList<string> GetGroups(string role);
}

public sealed class DomainGroupRequirement(string role) : IAuthorizationRequirement
{
    public string Role { get; } = role;
}

public sealed class DomainGroupAuthorizationHandler(IConfigurationGroups groups)
    : AuthorizationHandler<DomainGroupRequirement>
{
    private static readonly IReadOnlyDictionary<string, string[]> RoleHierarchy =
        new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            [PatchBoltRoles.Viewer] = [PatchBoltRoles.Viewer, PatchBoltRoles.Operator, PatchBoltRoles.Approver, PatchBoltRoles.Administrator],
            [PatchBoltRoles.Operator] = [PatchBoltRoles.Operator, PatchBoltRoles.Approver, PatchBoltRoles.Administrator],
            [PatchBoltRoles.Approver] = [PatchBoltRoles.Approver, PatchBoltRoles.Administrator],
            [PatchBoltRoles.Administrator] = [PatchBoltRoles.Administrator]
        };

    public static IReadOnlyList<string> GetInheritedRoles(string role) =>
        RoleHierarchy.TryGetValue(role, out var inherited) ? inherited : [role];

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, DomainGroupRequirement requirement)
    {
        if (context.User.Identity?.IsAuthenticated != true ||
            context.User.Identity is not WindowsIdentity ||
            context.User is not WindowsPrincipal principal)
            return Task.CompletedTask;

        if (GetInheritedRoles(requirement.Role).SelectMany(groups.GetGroups).Any(group => principal.IsInRole(group)))
            context.Succeed(requirement);
        return Task.CompletedTask;
    }
}
