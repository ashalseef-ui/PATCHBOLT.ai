using System.Security.Principal;
using Microsoft.AspNetCore.Authorization;

namespace PatchBolt.Application;

public static class PatchBoltRoles
{
    public const string Viewer = "Viewer";
    public const string Operator = "Operator";
    public const string Approver = "Approver";
    public const string Administrator = "Administrator";
}

public sealed class DomainGroupRequirement(string role) : IAuthorizationRequirement
{
    public string Role { get; } = role;
}

public sealed class DomainGroupAuthorizationHandler(IConfigurationGroups groups)
    : AuthorizationHandler<DomainGroupRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, DomainGroupRequirement requirement)
    {
        if (context.User.Identity?.IsAuthenticated != true) return Task.CompletedTask;
        if (context.User.Identity is WindowsIdentity && context.User is WindowsPrincipal principal)
        {
            var allowedGroups = groups.GetGroups(requirement.Role);
            if (allowedGroups.Any(group => principal.IsInRole(group)))
                context.Succeed(requirement);
        }
        return Task.CompletedTask;
    }
}

public interface IConfigurationGroups
{
    IReadOnlyList<string> GetGroups(string role);
}

public sealed class ConfigurationGroups(IConfiguration configuration) : IConfigurationGroups
{
    public IReadOnlyList<string> GetGroups(string role) =>
        configuration.GetSection($"Authorization:Groups:{role}").Get<string[]>() ?? [];
}
