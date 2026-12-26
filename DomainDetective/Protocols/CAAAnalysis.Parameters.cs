using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective;

public partial class CAAAnalysis {
    /// <summary>Issuers that may issue Verified Mark Certificates for BIMI logos. Without an <c>issuevmc</c> record any of them may.</summary>
    public List<string> CanIssueVmc { get; set; } = new();
    /// <summary>Whether the <c>issuevmc</c> records forbid Verified Mark Certificates from every issuer.</summary>
    public bool VmcIssuanceDenied { get; private set; }

    // The IANA registry of ACME validation methods, and drafts that certificate authorities already use.
    private static readonly HashSet<string> ValidationMethods = new(StringComparer.OrdinalIgnoreCase) {
        "http-01", "dns-01", "tls-sni-01", "tls-sni-02", "tls-alpn-01", "email-reply-00", "tkauth-01", "onion-csr-01",
        "bp-nodeid-00", "device-attest-01", "dns-account-01", "dns-persist-01"
    };

    /// <summary>Checks the parameters of RFC 8657. A certificate authority that supports them refuses to issue when they cannot be met.</summary>
    private static void CheckIssuanceParameters(string issuer, Dictionary<string, string> parameters, bool repeatedAccount, InternalLogger logger) {
        string? methods = FindParameter(parameters, "validationmethods");
        if (methods != null) {
            string[] names = methods.Split(',').Select(static name => name.Trim()).ToArray();
            // Names that start with "ca-" belong to the certificate authority.
            string[] unknown = names.Where(static name => !ValidationMethods.Contains(name) && !name.StartsWith("ca-", StringComparison.OrdinalIgnoreCase)).ToArray();
            if (unknown.Length > 0) {
                string listed = string.Join(", ", unknown.Select(static name => name.Length == 0 ? "(empty)" : name));
                logger.WriteWarningCode(CaaCodes.ValidationMethodsUnknown, "CAA for {0} lists unknown validation methods: {1}.{2}", issuer, listed,
                    unknown.Length == names.Length ? " None of the listed methods is known, so it cannot issue certificates." : string.Empty);
            }
        }
        string? account = FindParameter(parameters, "accounturi");
        if (repeatedAccount) {
            logger.WriteWarningCode(CaaCodes.AccountUriInvalid, "CAA for {0} names accounturi more than once in one record, so no account may request certificates.", issuer);
        } else if (account != null && !IsAbsoluteUri(account)) {
            logger.WriteWarningCode(CaaCodes.AccountUriInvalid, "CAA for {0} has accounturi '{1}', which is not a complete URI, so no account may request certificates.", issuer, account);
        }
    }

    private static string? FindParameter(Dictionary<string, string> parameters, string name) =>
        parameters.Where(pair => pair.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Select(static pair => pair.Value).FirstOrDefault();

    // A path such as /acct/1 parses as an absolute file URI on macOS and Linux.
    private static bool IsAbsoluteUri(string value) =>
        value.IndexOf(':') > 0 && Uri.TryCreate(value, UriKind.Absolute, out Uri? uri) && !uri.IsFile;

    /// <summary>RFC 8659 section 4.4 allows only mailto, http and https.</summary>
    private static bool IsReportUrl(string? value) {
        if (value == null || !IsAbsoluteUri(value)) return false;
        var uri = new Uri(value);
        return uri.Scheme == Uri.UriSchemeMailto ? value.IndexOf('@') > 0 : uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp;
    }
}
