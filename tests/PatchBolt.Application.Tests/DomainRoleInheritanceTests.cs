using PatchBolt.Application;
using PatchBolt.Web;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class DomainRoleInheritanceTests
{
    [Fact]
    public void Viewer_policy_accepts_every_higher_role_group()
    {
        Assert.Equal(
            new[] { PatchBoltRoles.Viewer, PatchBoltRoles.Operator, PatchBoltRoles.Approver, PatchBoltRoles.Administrator },
            DomainGroupAuthorizationHandler.GetInheritedRoles(PatchBoltRoles.Viewer));
    }

    [Fact]
    public void Operator_policy_includes_operator_approver_and_administrator()
    {
        Assert.Equal(
            new[] { PatchBoltRoles.Operator, PatchBoltRoles.Approver, PatchBoltRoles.Administrator },
            DomainGroupAuthorizationHandler.GetInheritedRoles(PatchBoltRoles.Operator));
    }

    [Fact]
    public void Approver_policy_includes_approver_and_administrator_only()
    {
        Assert.Equal(
            new[] { PatchBoltRoles.Approver, PatchBoltRoles.Administrator },
            DomainGroupAuthorizationHandler.GetInheritedRoles(PatchBoltRoles.Approver));
    }

    [Fact]
    public void Administrator_policy_does_not_inherit_lower_roles()
    {
        Assert.Equal(
            new[] { PatchBoltRoles.Administrator },
            DomainGroupAuthorizationHandler.GetInheritedRoles(PatchBoltRoles.Administrator));
    }

    [Fact]
    public void Unknown_role_does_not_gain_any_known_role()
    {
        Assert.Equal(new[] { "UnexpectedRole" },
            DomainGroupAuthorizationHandler.GetInheritedRoles("UnexpectedRole"));
    }
}
