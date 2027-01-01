using System.Net;
using Xunit;

namespace PatchBolt.Web.Tests;

public sealed class DeploymentRequestReviewEndpointTests
{
    [Fact]
    public async Task Administrator_review_history_is_administrator_only()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        using var operatorClient = factory.CreateOperatorClient();

        using var adminResponse = await administrator.GetAsync(
            "/api/deployment-requests/not-a-guid/reviews");
        using var operatorResponse = await operatorClient.GetAsync(
            "/api/deployment-requests/not-a-guid/reviews");

        Assert.Equal(HttpStatusCode.BadRequest, adminResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, operatorResponse.StatusCode);
    }
}
