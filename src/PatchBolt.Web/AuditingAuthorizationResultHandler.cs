using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using PatchBolt.Application;

namespace PatchBolt.Web;

public sealed class AuditingAuthorizationResultHandler(
    IAuditWriter audit,
    ILogger<AuditingAuthorizationResultHandler> logger) : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _defaultHandler = new();

    public async Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Forbidden && context.User.Identity?.IsAuthenticated == true)
        {
            try
            {
                var actor = context.User.Identity.Name ?? "Unknown";
                var target = $"{context.Request.Method} {context.Request.Path}";
                await audit.WriteAsync(actor, "Authorization denied", target, CancellationToken.None);
            }
            catch (Exception exception)
            {
                // The default authorization handler still returns Forbidden; an audit outage
                // must never turn a denied request into an allowed request.
                logger.LogError(exception, "Unable to persist an authorization-denial audit event.");
            }
        }

        await _defaultHandler.HandleAsync(next, context, policy, authorizeResult);
    }
}
