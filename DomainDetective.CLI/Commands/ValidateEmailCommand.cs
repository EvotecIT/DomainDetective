using DomainDetective.Reports.Console;
using DnsClientX;
using DomainDetective.Helpers;
using System;
using System.Text.Json;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="ValidateEmailCommand"/>.
/// </summary>
internal sealed class ValidateEmailSettings {
    /// <summary>Email address to validate.</summary>
    public string Email { get; set; } = string.Empty;

    /// <summary>DNS endpoint to use.</summary>
    public string? DnsEndpoint { get; set; }

    /// <summary>Enable SMTP probe.</summary>
    public bool SmtpProbe { get; set; }

    /// <summary>SMTP port.</summary>
    public int SmtpPort { get; set; } = 25;

    /// <summary>SMTP timeout (seconds).</summary>
    public int SmtpTimeoutSeconds { get; set; } = 20;

    /// <summary>Allow invalid SMTP TLS certificates when STARTTLS is used.</summary>
    public bool AllowInvalidSmtpCertificates { get; set; }

    /// <summary>Delay between SMTP probe attempts (seconds).</summary>
    public int SmtpProbeDelaySeconds { get; set; }

    /// <summary>Max SMTP hosts to try.</summary>
    public int SmtpMaxHosts { get; set; } = 1;

    /// <summary>SMTP retries on temporary failures.</summary>
    public int SmtpRetryCount { get; set; } = 1;

    /// <summary>SMTP retry delay (seconds).</summary>
    public int SmtpRetryDelaySeconds { get; set; } = 2;

    /// <summary>EHLO/HELO name.</summary>
    public string? SmtpHelloName { get; set; }

    /// <summary>MAIL FROM address.</summary>
    public string? SmtpFromAddress { get; set; }

    /// <summary>SMTP proxy host (SOCKS5).</summary>
    public string? SmtpProxyHost { get; set; }

    /// <summary>SMTP proxy port (SOCKS5).</summary>
    public int SmtpProxyPort { get; set; } = 1080;

    /// <summary>SMTP proxy username (SOCKS5).</summary>
    public string? SmtpProxyUsername { get; set; }

    /// <summary>SMTP proxy password (SOCKS5).</summary>
    public string? SmtpProxyPassword { get; set; }

    /// <summary>Enable catch-all detection.</summary>
    public bool CheckCatchAll { get; set; }

    /// <summary>Disable provider-specific SMTP rules.</summary>
    public bool DisableProviderRules { get; set; }

    /// <summary>Allow international local parts.</summary>
    public bool AllowInternational { get; set; }

    /// <summary>Treat ASCII letters as Latin during SMTPUTF8 mixed-script checks.</summary>
    public bool AsciiIsLatin { get; set; }

    /// <summary>Allow top-level-only domains.</summary>
    public bool AllowTopLevelDomains { get; set; }

    /// <summary>Check for Gravatar existence.</summary>
    public bool CheckGravatar { get; set; }

    /// <summary>Check Have I Been Pwned breach status.</summary>
    public bool CheckHaveIBeenPwned { get; set; }

    /// <summary>Have I Been Pwned API key.</summary>
    public string? HaveIBeenPwnedApiKey { get; set; }

    /// <summary>Override disposable domain list.</summary>
    public string? DisposableDomainsPath { get; set; }

    /// <summary>Override role account list.</summary>
    public string? RoleAccountsPath { get; set; }

    /// <summary>Override free provider list.</summary>
    public string? FreeProvidersPath { get; set; }

    /// <summary>Override B2C provider list.</summary>
    public string? B2CProvidersPath { get; set; }

    /// <summary>Do not treat free providers as B2C.</summary>
    public bool DisableFreeProvidersAsB2C { get; set; }

    /// <summary>SMTP rules JSON path.</summary>
    public string? SmtpRulesPath { get; set; }

    /// <summary>Disable built-in SMTP rules.</summary>
    public bool DisableBuiltinSmtpRules { get; set; }

    /// <summary>Allow catch-all probing for B2C providers.</summary>
    public bool AllowB2CCatchAll { get; set; }

    /// <summary>Enable provider web checks when available.</summary>
    public bool EnableProviderWebChecks { get; set; }

    /// <summary>Proton AUTH cookie value (AUTH-&lt;uid&gt; or raw value).</summary>
    public string? ProtonAuthCookie { get; set; }

    /// <summary>Proton uid value used for x-pm-uid.</summary>
    public string? ProtonUid { get; set; }

    /// <summary>Output JSON results.</summary>
    public bool Json { get; set; }
}

/// <summary>
/// Validates an email address.
/// </summary>
internal sealed class ValidateEmailCommand {
    /// <inheritdoc/>
    public async Task<int> ExecuteAsync(ValidateEmailSettings settings, CancellationToken cancellationToken) {
        if (settings.SmtpPort < 1 || settings.SmtpPort > 65535) {
            CliOutput.Error("Invalid SMTP port. Must be between 1 and 65535.");
            return ExitCode.Usage;
        }
        if (settings.SmtpProxyPort < 1 || settings.SmtpProxyPort > 65535) {
            CliOutput.Error("Invalid SMTP proxy port. Must be between 1 and 65535.");
            return ExitCode.Usage;
        }
        if (settings.SmtpTimeoutSeconds < 0) {
            CliOutput.Error("Invalid SMTP timeout. Must be zero or greater.");
            return ExitCode.Usage;
        }
        if (settings.SmtpMaxHosts < 1) {
            CliOutput.Error("Invalid SMTP max hosts. Must be 1 or greater.");
            return ExitCode.Usage;
        }
        if (settings.SmtpRetryCount < 0) {
            CliOutput.Error("Invalid SMTP retry count. Must be zero or greater.");
            return ExitCode.Usage;
        }
        if (settings.SmtpRetryDelaySeconds < 0) {
            CliOutput.Error("Invalid SMTP retry delay. Must be zero or greater.");
            return ExitCode.Usage;
        }
        if (settings.SmtpProbeDelaySeconds < 0) {
            CliOutput.Error("Invalid SMTP delay. Must be zero or greater.");
            return ExitCode.Usage;
        }

        var dnsEndpoint = DnsEndpoint.System;
        if (!string.IsNullOrWhiteSpace(settings.DnsEndpoint) &&
            (!Enum.TryParse(settings.DnsEndpoint, true, out dnsEndpoint) || !Enum.IsDefined(dnsEndpoint))) {
            throw new CliUsageException($"Unknown DNS endpoint '{settings.DnsEndpoint}'. Use: {string.Join(", ", Enum.GetNames<DnsEndpoint>())}.");
        }

        var hc = new DomainHealthCheck(dnsEndpoint);
        var options = new EmailAddressValidationOptions {
            AllowInternational = settings.AllowInternational,
            AsciiIsLatin = settings.AsciiIsLatin,
            AllowTopLevelDomains = settings.AllowTopLevelDomains,
            CheckSmtp = settings.SmtpProbe,
            CheckCatchAll = settings.CheckCatchAll,
            SmtpPort = settings.SmtpPort,
            SmtpTimeout = TimeSpan.FromSeconds(settings.SmtpTimeoutSeconds),
            AllowInvalidSmtpCertificates = settings.AllowInvalidSmtpCertificates,
            SmtpProbeDelay = TimeSpan.FromSeconds(settings.SmtpProbeDelaySeconds),
            SmtpMaxHosts = settings.SmtpMaxHosts,
            SmtpRetryCount = settings.SmtpRetryCount,
            SmtpRetryDelay = TimeSpan.FromSeconds(settings.SmtpRetryDelaySeconds),
            SmtpHelloName = settings.SmtpHelloName,
            SmtpFromAddress = settings.SmtpFromAddress,
            ApplyProviderPolicies = !settings.DisableProviderRules,
            DisableCatchAllForB2C = !settings.AllowB2CCatchAll,
            EnableProviderWebChecks = settings.EnableProviderWebChecks,
            ProtonAuthCookie = settings.ProtonAuthCookie,
            ProtonUid = settings.ProtonUid,
            CheckGravatar = settings.CheckGravatar,
            CheckHaveIBeenPwned = settings.CheckHaveIBeenPwned || !string.IsNullOrWhiteSpace(settings.HaveIBeenPwnedApiKey),
            HaveIBeenPwnedApiKey = settings.HaveIBeenPwnedApiKey,
            DisposableDomainsPath = settings.DisposableDomainsPath,
            RoleAccountsPath = settings.RoleAccountsPath,
            FreeProvidersPath = settings.FreeProvidersPath,
            B2CProvidersPath = settings.B2CProvidersPath,
            TreatFreeProvidersAsB2C = !settings.DisableFreeProvidersAsB2C,
            SmtpRulesPath = settings.SmtpRulesPath,
            UseBuiltinSmtpRules = !settings.DisableBuiltinSmtpRules
        };
        if (!string.IsNullOrWhiteSpace(settings.SmtpProxyHost)) {
            options.SmtpProxy = new EmailSmtpProxyOptions {
                Host = settings.SmtpProxyHost,
                Port = settings.SmtpProxyPort,
                Username = settings.SmtpProxyUsername,
                Password = settings.SmtpProxyPassword
            };
        }

        await hc.VerifyEmailAddress(settings.Email, options, cancellationToken);
        var result = hc.EmailAddressValidationAnalysis;
        if (result == null) {
            CliOutput.Error("Email validation results are unavailable.");
            return 1;
        }

        if (settings.Json) {
            var json = JsonSerializer.Serialize(result, JsonOptions.Default);
            Console.WriteLine(json);
        } else {
            Terminal.Write(LookupConsoleView.Build(result));
        }
        return 0;
    }
}
