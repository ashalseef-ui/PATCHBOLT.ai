using Microsoft.AspNetCore.Authorization;
using PatchBolt.Application;

namespace PatchBolt.Web;

public static class AuthorizationSetup
{
    public static IServiceCollection AddPatchBoltAuthorization(this IServiceCollection services)
    {
        services.AddSingleton<IConfigurationGroups, ConfigurationGroups>();
        services.AddSingleton<IAuthorizationHandler, DomainGroupAuthorizationHandler>();
        services.AddAuthorization(options =>
        {
            options.FallbackPolicy = new AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser().Build();
            AddRole(options, PatchBoltRoles.Viewer);
            AddRole(options, PatchBoltRoles.Operator);
            AddRole(options, PatchBoltRoles.Approver);
            AddRole(options, PatchBoltRoles.Administrator);
        });
        return services;
    }

    private static void AddRole(AuthorizationOptions options, string role) =>
        options.AddPolicy(role, policy =>
        {
            policy.RequireAuthenticatedUser();
            policy.AddRequirements(new DomainGroupRequirement(role));
        });
}
