using DomainDetective.Toolbox.Components.Tools.Network;

namespace DomainDetective.Website.Tests;

public sealed class SubnetCalculatorToolComponentTests : BunitContext {
    [Fact]
    public void CalculatesSplitsAndChecksAnAddress() {
        var component = Render<SubnetCalculatorTool>();
        component.Find("#subnet-text").Change("2001:db8::/32");
        component.Find("#subnet-split").Change("/64");
        component.Find("#subnet-address").Change("2001:db8::1");
        component.Find("#subnet-form").Submit();

        Assert.Equal("2001:db8::1 is inside 2001:db8::/32.", component.Find("#subnet-match").TextContent);
        Assert.Contains("4,294,967,296 subnets", component.Markup);
        Assert.Contains("Showing the first 256", component.Markup);

        component.Find("#subnet-text").Change("10/8");
        component.Find("#subnet-form").Submit();
        Assert.Contains("Enter a subnet", component.Find("#subnet-error").TextContent);
        Assert.Empty(component.FindAll(".result-table"));
    }

    [Fact]
    public void MergesAList() {
        var component = Render<SubnetCalculatorTool>();
        component.Find("#merge-text").Change("192.0.2.0/25\n192.0.2.128/25");
        component.Find("#merge-form").Submit();

        Assert.Equal("192.0.2.0/24", component.Find("#merge-result").GetAttribute("value"));
    }
}
