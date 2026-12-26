using DomainDetective.Monitoring;
using System.Collections.Generic;
using System.Reflection;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestBgpPrefixMonitor
{
    private class CaptureNotifier : INotificationSender
    {
        public readonly List<string> Messages = new();
        public Task SendAsync(string message, CancellationToken ct = default)
        {
            Messages.Add(message);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task SendsNotificationOnAsChange()
    {
        var notifier = new CaptureNotifier();
        var results = new[]
        {
            new Dictionary<string, int> { ["1.1.1.0/24"] = 65000 },
            new Dictionary<string, int> { ["1.1.1.0/24"] = 65001 }
        };
        var call = 0;
        var monitor = new BgpPrefixMonitor
        {
            Domain = "example.com",
            Notifier = notifier,
            QueryOverride = _ => Task.FromResult(results[call++])
        };
        await monitor.RunAsync();
        await monitor.RunAsync();
        Assert.Contains(notifier.Messages, m => m.Contains("changed"));
    }

    [Fact]
    public void CanStartAndStopMultipleTimes()
    {
        var monitor = new BgpPrefixMonitor
        {
            Domain = "example.com",
            QueryOverride = _ => Task.FromResult(new Dictionary<string, int>())
        };
        for (int i = 0; i < 3; i++)
        {
            monitor.Start();
            Assert.True(monitor.IsRunning);
            monitor.Stop();
            Assert.False(monitor.IsRunning);
        }
    }

    [Fact]
    public void ParsePrefixesParsesDocument()
    {
        var method = typeof(BgpPrefixMonitor).GetMethod(
            "ParsePrefixes",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        using var doc = JsonDocument.Parse(
            "{\"data\":{\"resource\":\"1.1.1.0/24\",\"asns\":[{\"asn\":65001},{\"asn\":65000}]}}"
        );
        var result = (Dictionary<string, int[]>)method.Invoke(null, new object?[] { doc })!;
        Assert.Single(result);
        Assert.Equal(new[] { 65001, 65000 }, result["1.1.1.0/24"]);
    }
     
    [Fact]
    public void FactoryMethodsSetNotifier()
    {
        var monitor = new BgpPrefixMonitor { Domain = "example.com" };
        monitor.UseWebhook("https://example.com");
        Assert.IsType<WebhookNotificationSender>(monitor.Notifier);

        var port = PortHelper.GetFreePort();
        monitor.UseEmail("smtp", port, false, "from@e.com", "to@e.com");
        Assert.IsType<EmailNotificationSender>(monitor.Notifier);
        PortHelper.ReleasePort(port);

        monitor.UseCustom((_, _) => Task.CompletedTask);
        Assert.IsType<DelegateNotificationSender>(monitor.Notifier);
    }
}
