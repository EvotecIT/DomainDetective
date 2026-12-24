using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using DomainDetective.Helpers;

namespace DomainDetective.Tests;

public class TestCertificateTrust {
    private const X509ChainStatusFlags Unknown = X509ChainStatusFlags.RevocationStatusUnknown;
    private const X509ChainStatusFlags Offline = X509ChainStatusFlags.OfflineRevocation;

    [Theory]
    [InlineData(SslPolicyErrors.None, X509ChainStatusFlags.NoError, true, false)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, Unknown | Offline, true, true)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, X509ChainStatusFlags.Revoked, false, false)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, Unknown | X509ChainStatusFlags.Revoked, false, true)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, Unknown | X509ChainStatusFlags.UntrustedRoot, false, true)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, Offline | X509ChainStatusFlags.NotTimeValid, false, true)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch, Unknown, false, true)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, X509ChainStatusFlags.NoError, false, false)]
    public void OnlyAnUnavailableRevocationAnswerIsTolerated(SslPolicyErrors errors, X509ChainStatusFlags flags, bool trusted, bool unknown) {
        var statuses = Enum.GetValues(typeof(X509ChainStatusFlags)).Cast<X509ChainStatusFlags>()
            .Where(flag => flag != X509ChainStatusFlags.NoError && (flags & flag) == flag)
            .Select(flag => new X509ChainStatus { Status = flag }).ToArray();
        Assert.Equal(trusted, CertificateTrust.IsTrusted(errors, statuses, out var revocationUnknown));
        Assert.Equal(unknown, revocationUnknown);
        Assert.Equal((flags & X509ChainStatusFlags.Revoked) != 0, CertificateTrust.IsRevoked(statuses));
    }

    [Theory]
    [InlineData(Unknown, X509ChainStatusFlags.NoError, false)]
    [InlineData(X509ChainStatusFlags.NoError, Offline, true)]
    [InlineData(Unknown, Unknown, true)]
    public void AnAnswerAboutTheLeafDoesNotSettleItsIssuer(X509ChainStatusFlags leaf, X509ChainStatusFlags issuer, bool stillUnknown) =>
        Assert.Equal(stillUnknown, CertificateTrust.IsIssuerRevocationUnknown(new[] {
            new[] { new X509ChainStatus { Status = leaf } }, new[] { new X509ChainStatus { Status = issuer } }, Array.Empty<X509ChainStatus>()
        }));
}
