using DomainDetective.PowerShell;
using Xunit;

namespace DomainDetective.Tests;

public class TestInvokeDomainWizardSelection {
    [Theory]
    [InlineData("quick")]
    [InlineData("email")]
    [InlineData("dns")]
    public void FocusedPresetsOnlyHoldChecksThatRunAgainstADomain(string name) {
        var preset = CmdletInvokeDomainWizard.GetPreset(name)!.Value;

        Assert.NotEmpty(preset.Checks!);
        Assert.All(preset.Checks!, check => Assert.True(DomainHealthCheck.SupportsDomainVerification(check), check.ToString()));
        Assert.False(preset.PlainHttp);
        Assert.False(preset.Takeover);
    }

    [Fact]
    public void StandardPresetRunsTheDefaultChecksAndBothAddOns() {
        var preset = CmdletInvokeDomainWizard.GetPreset("standard")!.Value;

        Assert.Null(preset.Checks);
        Assert.True(preset.PlainHttp);
        Assert.True(preset.Takeover);
    }

    [Fact]
    public void CustomSelectionHasNoPreset() => Assert.Null(CmdletInvokeDomainWizard.GetPreset("custom"));
}
