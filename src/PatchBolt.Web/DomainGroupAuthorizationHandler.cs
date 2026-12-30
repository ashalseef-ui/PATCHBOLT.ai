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
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context, DomainGroupRequirement requirement)
    {
        if (context.User.Identity?.IsAuthenticated != true) return Task.CompletedTask;
        if (context.User.Identity is WindowsIdentity && context.User is WindowsPrincipal principal)
        {
            if (groups.GetGroups(requirement.Role).Any(group => principal.IsInRole(group)))
                context.Succeed(requirement);
        }
        return Task.CompletedTask;
    }
}
