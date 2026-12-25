using DomainDetective.Toolbox.Components.Tools.EmailSecurity;

namespace DomainDetective.Website.Tests;

public sealed class DkimToolComponentTests : BunitContext {
    [Theory]
    [InlineData("k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=", "Pass")]
    [InlineData("v=DKIM1; k=ed25519; p=AAAA", "Fail")]
    public async Task SelectorCardAcceptsValidKeysWithoutAVersionOrAnRsaLength(string record, string status) {
        using var health = new DomainHealthCheck();
        await health.CheckDKIM(record, "selector1");

        var cut = Render<DkimTool>(parameters => parameters
            .Add(component => component.HealthCheck, health)
            .Add(component => component.Domain, "example.com"));

        var card = cut.FindAll(".result-card-header").Single(header => header.TextContent.Contains("Selector selector1"));
        Assert.Equal(status, card.QuerySelector(".status-badge")!.TextContent.Trim());
    }
}
