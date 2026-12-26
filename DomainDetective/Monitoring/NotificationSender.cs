using System;
using System.Net.Http;
using System.Text;
using MailKit;
using MailKit.Net.Smtp;
using MimeKit;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Monitoring;

/// <summary>Defines notification sending behavior.</summary>
/// <remarks>
/// Implementations can deliver messages through various channels such as
/// webhooks or email.
/// </remarks>
public interface INotificationSender
{
    /// <summary>Sends a notification message.</summary>
    Task SendAsync(string message, CancellationToken ct = default);
}

/// <summary>Sends notifications via HTTP webhook.</summary>
/// <remarks>
/// The message payload is sent as UTF-8 plain text to the configured URL. Timeouts, connection
/// failures and temporary server errors are tried up to three times; a reply other than success is an error.
/// </remarks>
public class WebhookNotificationSender : INotificationSender
{
    private const int Attempts = 3;
    private static readonly TimeSpan AttemptTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(30);
    // No cookies: one that a webhook sets must not reach another webhook on the same host.
    private static readonly Lazy<HttpClient> Client = new(() =>
    {
        NetFrameworkTls.EnsureEnabled();
        var client = new HttpClient(new HttpClientHandler { UseCookies = false });
        client.DefaultRequestHeaders.UserAgent.ParseAdd(SharedHttpClient.Instance.DefaultRequestHeaders.UserAgent.ToString());
        return client;
    });
    /// <summary>Gets the url value.</summary>
    public string Url { get; }

    /// <summary>Initializes a new instance of the WebhookNotificationSender class.</summary>
    public WebhookNotificationSender(string url)
    {
        Url = url;
    }

    /// <summary>Executes the send async operation.</summary>
    public async Task SendAsync(string message, CancellationToken ct = default)
    {
        for (int attempt = 1; ; attempt++)
        {
            string failure;
            bool temporary = true;
            Exception? cause = null;
            TimeSpan delay = TimeSpan.FromSeconds(attempt);
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(AttemptTimeout);
                try
                {
                    using var request = new HttpRequestMessage(HttpMethod.Post, Url) { Content = new StringContent(message, Encoding.UTF8, "text/plain") };
                    using var response = await Client.Value.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
                    if (response.IsSuccessStatusCode)
                    {
                        return;
                    }
                    int status = (int)response.StatusCode;
                    failure = $"it replied with status {status}";
                    temporary = status == 408 || status == 429 || status >= 500;
                    var retryAfter = response.Headers.RetryAfter;
                    TimeSpan? wait = retryAfter?.Delta ?? (retryAfter?.Date is { } date ? date - DateTimeOffset.UtcNow : null);
                    if (wait is { } requested && requested > delay)
                    {
                        delay = requested < MaxRetryDelay ? requested : MaxRetryDelay;
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    failure = "it did not reply in time";
                }
                catch (HttpRequestException error)
                {
                    failure = "the connection failed";
                    cause = error;
                }
            }

            if (!temporary || attempt == Attempts)
            {
                // The path of a webhook URL is often its password, so the message names only the host.
                string host = Uri.TryCreate(Url, UriKind.Absolute, out var uri) ? uri.Host : "the webhook";
                throw new HttpRequestException($"The notification was not delivered to {host}: {failure}.", cause);
            }
            await Task.Delay(delay, ct).ConfigureAwait(false);
        }
    }
}

/// <summary>Sends notifications via SMTP.</summary>
/// <remarks>
/// A plain text email is constructed and sent using the provided SMTP
/// connection information.
/// </remarks>
public class EmailNotificationSender : INotificationSender
{
    internal static Func<ISmtpClient> CreateClient { get; set; } = () => new SmtpClient();
    /// <summary>Gets or sets the smtp host value.</summary>
    public string SmtpHost { get; set; } = "localhost";
    /// <summary>Gets or sets the port value.</summary>
    public int Port { get; set; } = 25;
    /// <summary>Gets or sets the use ssl value.</summary>
    public bool UseSsl { get; set; }
    /// <summary>Gets or sets the from value.</summary>
    public string From { get; set; } = string.Empty;
    /// <summary>Gets or sets the to value.</summary>
    public string To { get; set; } = string.Empty;
    /// <summary>Gets or sets the username value.</summary>
    public string? Username { get; set; }
    /// <summary>Gets or sets the password value.</summary>
    public string? Password { get; set; }

    /// <summary>Executes the send async operation.</summary>
    public async Task SendAsync(string message, CancellationToken ct = default)
    {
        var email = new MimeMessage();
        email.From.Add(MailboxAddress.Parse(From));
        email.To.Add(MailboxAddress.Parse(To));
        email.Subject = "DomainDetective Notification";
        email.Body = new TextPart("plain") { Text = message };

        using var client = CreateClient();
        await client.ConnectAsync(SmtpHost, Port, UseSsl, ct);
        string? userName = Username;
        if (!string.IsNullOrEmpty(userName))
        {
            await client.AuthenticateAsync(userName!, Password ?? string.Empty, ct);
        }
        await client.SendAsync(email, ct);
        await client.DisconnectAsync(true, ct);
    }
}
