using Microsoft.Extensions.Configuration;
using PatchBolt.Application;
using PatchBolt.Web;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class ConfigurationGroupsTests
{
    [Fact]
    public void Reads_role_group_mappings_from_server_configuration()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Authorization:Groups:Viewer:0"] = @"DOMAIN\PatchBolt-Readers",
                ["Authorization:Groups:Viewer:1"] = @"DOMAIN\PatchBolt-Operators",
                ["Authorization:Groups:Administrator:0"] = @"DOMAIN\PatchBolt-Admins"
            })
            .Build();

        var groups = new ConfigurationGroups(configuration);

        Assert.Equal(new[] { @"DOMAIN\PatchBolt-Readers", @"DOMAIN\PatchBolt-Operators" },
            groups.GetGroups(PatchBoltRoles.Viewer));
        Assert.Equal(new[] { @"DOMAIN\PatchBolt-Admins" },
            groups.GetGroups(PatchBoltRoles.Administrator));
    }

    [Fact]
    public void Missing_role_mapping_is_empty_and_deny_by_default()
    {
        var configuration = new ConfigurationBuilder().Build();
        var groups = new ConfigurationGroups(configuration);

        Assert.Empty(groups.GetGroups(PatchBoltRoles.Operator));
        Assert.Empty(groups.GetGroups("UnknownRole"));
    }
}
