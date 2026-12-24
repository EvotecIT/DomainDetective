namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateValidateEmail() {
        var command = new Command("ValidateEmail", "Validate an email address.") { Group = "Email" };
        command.Alias("email-validate");
        command.Examples.Add(new CommandExample("DomainDetective ValidateEmail user@example.com"));
        command.Examples.Add(new CommandExample("DomainDetective ValidateEmail user@example.com --smtp --catch-all"));
        var binding = new CommandBinding<ValidateEmailSettings>(command);
        binding.Argument<string>("email", "Email address to validate.", required: true, (s, v) => s.Email = v);
        binding.Option(new[] { "--dns-endpoint" }, "DNS endpoint to use.", "endpoint", s => s.DnsEndpoint, (s, v) => s.DnsEndpoint = v);
        binding.Option(new[] { "--smtp" }, "Enable SMTP probe.", null, s => s.SmtpProbe, (s, v) => s.SmtpProbe = v);
        binding.Option(new[] { "--smtp-port" }, "SMTP port.", "port", s => s.SmtpPort, (s, v) => s.SmtpPort = v);
        binding.Option(new[] { "--smtp-timeout" }, "SMTP timeout (seconds).", "seconds", s => s.SmtpTimeoutSeconds, (s, v) => s.SmtpTimeoutSeconds = v);
        binding.Option(new[] { "--smtp-allow-invalid-cert" }, "Allow invalid SMTP TLS certificates when STARTTLS is used.", null, s => s.AllowInvalidSmtpCertificates, (s, v) => s.AllowInvalidSmtpCertificates = v);
        binding.Option(new[] { "--smtp-delay" }, "Delay between SMTP probe attempts (seconds).", "seconds", s => s.SmtpProbeDelaySeconds, (s, v) => s.SmtpProbeDelaySeconds = v);
        binding.Option(new[] { "--smtp-max-hosts" }, "Max SMTP hosts to try.", "count", s => s.SmtpMaxHosts, (s, v) => s.SmtpMaxHosts = v);
        binding.Option(new[] { "--smtp-retries" }, "SMTP retries on temporary failures.", "count", s => s.SmtpRetryCount, (s, v) => s.SmtpRetryCount = v);
        binding.Option(new[] { "--smtp-retry-delay" }, "SMTP retry delay (seconds).", "seconds", s => s.SmtpRetryDelaySeconds, (s, v) => s.SmtpRetryDelaySeconds = v);
        binding.Option(new[] { "--smtp-hello" }, "EHLO/HELO name.", "name", s => s.SmtpHelloName, (s, v) => s.SmtpHelloName = v);
        binding.Option(new[] { "--smtp-from" }, "MAIL FROM address.", "address", s => s.SmtpFromAddress, (s, v) => s.SmtpFromAddress = v);
        binding.Option(new[] { "--smtp-proxy-host" }, "SMTP proxy host (SOCKS5).", "host", s => s.SmtpProxyHost, (s, v) => s.SmtpProxyHost = v);
        binding.Option(new[] { "--smtp-proxy-port" }, "SMTP proxy port (SOCKS5).", "port", s => s.SmtpProxyPort, (s, v) => s.SmtpProxyPort = v);
        binding.Option(new[] { "--smtp-proxy-user" }, "SMTP proxy username (SOCKS5).", "user", s => s.SmtpProxyUsername, (s, v) => s.SmtpProxyUsername = v);
        binding.Option(new[] { "--smtp-proxy-pass" }, "SMTP proxy password (SOCKS5).", "pass", s => s.SmtpProxyPassword, (s, v) => s.SmtpProxyPassword = v);
        binding.Option(new[] { "--catch-all" }, "Enable catch-all detection.", null, s => s.CheckCatchAll, (s, v) => s.CheckCatchAll = v);
        binding.Option(new[] { "--no-provider-rules" }, "Disable provider-specific SMTP rules.", null, s => s.DisableProviderRules, (s, v) => s.DisableProviderRules = v);
        binding.Option(new[] { "--allow-international" }, "Allow international local parts.", null, s => s.AllowInternational, (s, v) => s.AllowInternational = v);
        binding.Option(new[] { "--ascii-is-latin" }, "Treat ASCII as Latin in mixed-script checks; use --allow-international for non-ASCII local parts. Not comprehensive homograph detection.", null, s => s.AsciiIsLatin, (s, v) => s.AsciiIsLatin = v);
        binding.Option(new[] { "--allow-tld" }, "Allow top-level-only domains.", null, s => s.AllowTopLevelDomains, (s, v) => s.AllowTopLevelDomains = v);
        binding.Option(new[] { "--gravatar" }, "Check for Gravatar existence.", null, s => s.CheckGravatar, (s, v) => s.CheckGravatar = v);
        binding.Option(new[] { "--hibp" }, "Check Have I Been Pwned breach status.", null, s => s.CheckHaveIBeenPwned, (s, v) => s.CheckHaveIBeenPwned = v);
        binding.Option(new[] { "--hibp-api-key" }, "Have I Been Pwned API key.", "key", s => s.HaveIBeenPwnedApiKey, (s, v) => s.HaveIBeenPwnedApiKey = v);
        binding.Option(new[] { "--disposable-domains" }, "Override disposable domain list.", "path", s => s.DisposableDomainsPath, (s, v) => s.DisposableDomainsPath = v);
        binding.Option(new[] { "--role-accounts" }, "Override role account list.", "path", s => s.RoleAccountsPath, (s, v) => s.RoleAccountsPath = v);
        binding.Option(new[] { "--free-providers" }, "Override free provider list.", "path", s => s.FreeProvidersPath, (s, v) => s.FreeProvidersPath = v);
        binding.Option(new[] { "--b2c-providers" }, "Override B2C provider list.", "path", s => s.B2CProvidersPath, (s, v) => s.B2CProvidersPath = v);
        binding.Option(new[] { "--no-free-as-b2c" }, "Do not treat free providers as B2C.", null, s => s.DisableFreeProvidersAsB2C, (s, v) => s.DisableFreeProvidersAsB2C = v);
        binding.Option(new[] { "--smtp-rules" }, "SMTP rules JSON path.", "path", s => s.SmtpRulesPath, (s, v) => s.SmtpRulesPath = v);
        binding.Option(new[] { "--no-builtin-smtp-rules" }, "Disable built-in SMTP rules.", null, s => s.DisableBuiltinSmtpRules, (s, v) => s.DisableBuiltinSmtpRules = v);
        binding.Option(new[] { "--allow-b2c-catch-all" }, "Allow catch-all probing for B2C providers.", null, s => s.AllowB2CCatchAll, (s, v) => s.AllowB2CCatchAll = v);
        binding.Option(new[] { "--provider-web" }, "Enable provider web checks when available.", null, s => s.EnableProviderWebChecks, (s, v) => s.EnableProviderWebChecks = v);
        binding.Option(new[] { "--proton-auth" }, "Proton AUTH cookie value (AUTH-&lt;uid&gt; or raw value).", "value", s => s.ProtonAuthCookie, (s, v) => s.ProtonAuthCookie = v);
        binding.Option(new[] { "--proton-uid" }, "Proton uid value used for x-pm-uid.", "value", s => s.ProtonUid, (s, v) => s.ProtonUid = v);
        binding.Option(new[] { "--json" }, "Output JSON results.", null, s => s.Json, (s, v) => s.Json = v);
        binding.SetAction((context, settings) => new ValidateEmailCommand().ExecuteAsync(settings, context.CancellationToken));
        return command;
    }
}
