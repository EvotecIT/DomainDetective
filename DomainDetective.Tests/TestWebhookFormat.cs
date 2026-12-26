using System.Text.Json;
using System.Threading.Tasks;
using DomainDetective.Monitoring;

namespace DomainDetective.Tests;

public class TestWebhookFormat {
    private const string Message = "SPF of <example.com> & \"others\" changed";

    [Theory]
    [InlineData("https://hooks.slack.com/services/T/B/x", WebhookFormat.Auto, WebhookFormat.Slack)]
    [InlineData("https://hooks.slack.com.example.net/x", WebhookFormat.Auto, WebhookFormat.PlainText)]
    [InlineData("https://prod-1.westeurope.logic.azure.com/workflows/x", WebhookFormat.Auto, WebhookFormat.PlainText)]
    [InlineData("https://prod-1.westeurope.logic.azure.com/workflows/x", WebhookFormat.Teams, WebhookFormat.Teams)]
    [InlineData("https://hooks.slack.com/services/T/B/x", WebhookFormat.PlainText, WebhookFormat.PlainText)]
    public void OnlySlackIsRecognizedByItsAddress(string url, WebhookFormat requested, WebhookFormat expected) =>
        Assert.Equal(expected, Assert.IsType<WebhookNotificationSender>(NotificationSenderFactory.CreateWebhook(url, requested)).Format);

    [Fact]
    public async Task PlainTextIsSentAsItIs() {
        using var content = new WebhookNotificationSender("https://example.com/hook").CreateContent(Message);

        Assert.Equal("text/plain", content.Headers.ContentType!.MediaType);
        Assert.Equal(Message, await content.ReadAsStringAsync());
    }

    [Fact]
    public async Task SlackGetsEscapedJsonText() {
        JsonElement body = await ReadAsync(WebhookFormat.Slack);

        Assert.Equal("SPF of &lt;example.com&gt; &amp; \"others\" changed", body.GetProperty("text").GetString());
    }

    [Fact]
    public async Task TeamsGetsAnAdaptiveCard() {
        JsonElement body = await ReadAsync(WebhookFormat.Teams);

        Assert.Equal("message", body.GetProperty("type").GetString());
        JsonElement attachment = Assert.Single(body.GetProperty("attachments").EnumerateArray());
        Assert.Equal("application/vnd.microsoft.card.adaptive", attachment.GetProperty("contentType").GetString());
        Assert.Equal("AdaptiveCard", attachment.GetProperty("content").GetProperty("type").GetString());
        Assert.Equal(Message, Assert.Single(attachment.GetProperty("content").GetProperty("body").EnumerateArray()).GetProperty("text").GetString());
    }

    private static async Task<JsonElement> ReadAsync(WebhookFormat format) {
        using var content = new WebhookNotificationSender("https://example.com/hook", format).CreateContent(Message);
        Assert.Equal("application/json", content.Headers.ContentType!.MediaType);
        return JsonDocument.Parse(await content.ReadAsStringAsync()).RootElement;
    }
}
