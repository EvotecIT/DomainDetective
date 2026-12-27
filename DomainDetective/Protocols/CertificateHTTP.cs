using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using DnsClientX;

namespace DomainDetective {
    /// <summary>
    /// Represents certificate validation results for an HTTP endpoint.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// Validation includes hostname matching and chain verification using the
    /// system trust store.
    /// </remarks>
    public partial class CertificateAnalysis : IHasAssessments, IDisposable {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>Gets or sets the URL that was checked.</summary>
        public string Url { get; set; } = string.Empty;
        /// <summary>Gets or sets a value indicating whether the certificate chain is valid.</summary>
        public bool IsValid { get; set; }
        /// <summary>
        /// Gets whether revocation could not be checked, for example because the CRL or OCSP server did not answer.
        /// The certificate can still be valid.
        /// </summary>
        public bool RevocationStatusUnknown { get; private set; }
        /// <summary>Gets whether the most recent operation evaluated system chain trust.</summary>
        public bool ChainValidationPerformed { get; set; }
        /// <summary>Gets whether the most recent operation evaluated a requested hostname.</summary>
        public bool HostnameValidationPerformed { get; set; }
        /// <summary>Gets whether the current evidence came from a supplied certificate without contacting an endpoint.</summary>
        public bool ProvidedCertificateInspection { get; private set; }
        /// <summary>Gets or sets a value indicating whether the endpoint was reachable.</summary>
        public bool IsReachable { get; set; }
        /// <summary>Gets the best-effort failure reason when the endpoint probe does not complete successfully.</summary>
        public string? FailureReason { get; private set; }
        /// <summary>Gets the normalized failure kind when the endpoint probe does not complete successfully.</summary>
        public CertificateFailureKind FailureKind { get; private set; }
        /// <summary>Gets whether the certificate matches the requested host.</summary>
        public bool HostnameMatch { get; private set; }
        /// <summary>Gets or sets the number of days until expiry.</summary>
        public int DaysToExpire { get; set; }
        /// <summary>Gets the total validity period in days.</summary>
        public int DaysValid { get; private set; }
        /// <summary>Gets a value indicating whether the certificate has expired.</summary>
        public bool IsExpired { get; private set; }

        /// <summary>Gets the negotiated HTTP protocol version.</summary>
        public Version? ProtocolVersion { get; private set; }

        /// <summary>Gets a value indicating HTTP/2 support.</summary>
        public bool Http2Supported { get; private set; }

        /// <summary>Gets a value indicating HTTP/3 support.</summary>
        public bool Http3Supported { get; private set; }

        /// <summary>Gets or sets the leaf certificate.</summary>
        /// <remarks>Library-created certificates remain valid until the next analysis or disposal. Certificates supplied through this setter remain owned by the caller.</remarks>
        public X509Certificate2? Certificate { get; set; }

        /// <summary>Gets the certificate chain.</summary>
        public List<X509Certificate2> Chain { get; private set; } = new();
        /// <summary>Most recent source used to populate <see cref="Chain"/>.</summary>
        public string ChainSource { get; private set; } = string.Empty;
        /// <summary>Ordered unique list of chain acquisition sources observed during analysis.</summary>
        public List<string> ChainSourceHistory { get; private set; } = new();
        /// <summary>Gets OCSP endpoints from the certificate.</summary>
        public List<string> OcspUrls { get; private set; } = new();
        /// <summary>Gets CRL endpoints from the certificate.</summary>
        public List<string> CrlUrls { get; private set; } = new();
        /// <summary>Gets a value indicating whether the certificate is revoked according to OCSP.</summary>
        public bool? OcspRevoked { get; private set; }
        /// <summary>Gets a value indicating whether the certificate is revoked according to CRL.</summary>
        public bool? CrlRevoked { get; private set; }
        /// <summary>Gets or sets the HTTP request timeout.</summary>
        public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>Whole URL-analysis cancellation budget, including redirects, protocol probes and certificate enrichment.</summary>
        public TimeSpan AnalysisTimeout { get; set; } = TimeSpan.FromSeconds(60);
        /// <summary>Budget for one auxiliary TLS version probe, including address resolution and connection.</summary>
        public TimeSpan ProtocolProbeTimeout { get; set; } = TimeSpan.FromSeconds(5);
        /// <summary>Whether the configured certificate analysis finished before its whole-analysis deadline.</summary>
        public bool AnalysisComplete { get; private set; }
        /// <summary>Whether all TLS version probes produced conclusive remote evidence.</summary>
        public bool ProtocolSupportComplete { get; private set; }
        /// <summary>Whether TLS 1.0 and TLS 1.1 support were both conclusively observed.</summary>
        public bool LegacyProtocolSupportComplete { get; private set; }
        /// <summary>
        /// Gets the actual remote address reached by the origin probe. On .NET Framework full-HTTP
        /// analysis this comes from a paired direct TLS handshake because HttpClientHandler does not
        /// expose its transport socket.
        /// </summary>
        public IPAddress? RemoteAddress { get; private set; }
        /// <summary>Optional resolver that returns addresses approved for outbound connections.</summary>
        public Func<string, CancellationToken, Task<IReadOnlyList<IPAddress>>>? OutboundAddressResolver { get; set; }
        internal Func<AddressFamily, TcpClient> TcpClientFactory { get; set; } = family =>
            family == AddressFamily.Unspecified ? new TcpClient() : new TcpClient(family);
        /// <summary>Gets redirect target hosts observed during the most recent HTTP analysis.</summary>
        public List<string> RedirectTargets { get; private set; } = new();
        /// <summary>Gets DNS names listed in the certificate subject alternative name extension.</summary>
        public List<string> SubjectAlternativeNames { get; private set; } = new();
        /// <summary>Gets wildcard entries with matching subdomains.</summary>
        public Dictionary<string, List<string>> WildcardSubdomains { get; private set; } = new();
        /// <summary>Gets a value indicating whether the certificate contains wildcard names.</summary>
        public bool IsWildcardCertificate { get; private set; }
        /// <summary>Gets a value indicating the certificate secures multiple unrelated hosts.</summary>
        public bool SecuresUnrelatedHosts { get; private set; }
        /// <summary>Gets a value indicating whether the certificate is self-signed.</summary>
        public bool IsSelfSigned { get; private set; }
        /// <summary>Gets the public key algorithm.</summary>
        public string KeyAlgorithm { get; private set; } = string.Empty;
        /// <summary>Gets the key size in bits.</summary>
        public int KeySize { get; private set; }
        /// <summary>Indicates if the certificate uses a key under 2048 bits.</summary>
        public bool WeakKey { get; private set; }
        /// <summary>Indicates if the certificate is signed with SHA-1.</summary>
        public bool Sha1Signature { get; private set; }
        /// <summary>Indicates if the certificate uses RSA-PSS for its signature.</summary>
        public bool RsaPssSignature { get; private set; }
        /// <summary>Indicates if the certificate contains an EKU extension.</summary>
        public bool HasEnhancedKeyUsageExtension { get; private set; }
        /// <summary>Indicates if the certificate contains the Any EKU OID value.</summary>
        public bool HasAnyExtendedKeyUsageOid { get; private set; }

        /// <summary>Represents the has any extended key usage value.</summary>
        [Obsolete("Use HasAnyExtendedKeyUsageOid.")]
        [EditorBrowsable(EditorBrowsableState.Never)]
        public bool HasAnyExtendedKeyUsage {
            get { return HasAnyExtendedKeyUsageOid; }
            private set { HasAnyExtendedKeyUsageOid = value; }
        }
        /// <summary>Indicates if the certificate allows server authentication.</summary>
        public bool AllowsServerAuthentication { get; private set; }
        /// <summary>Indicates if the certificate allows client authentication.</summary>
        public bool AllowsClientAuthentication { get; private set; }
        /// <summary>Indicates if the certificate allows secure email usage.</summary>
        public bool AllowsSecureEmail { get; private set; }
        /// <summary>List of EKU OIDs on the certificate.</summary>
        public List<string> ExtendedKeyUsageOids { get; private set; } = new();
        /// <summary>List of EKU friendly names for the certificate.</summary>
        public List<string> ExtendedKeyUsageFriendlyNames { get; private set; } = new();
        /// <summary>Normalized EKU authentication profile for filtering/reporting.</summary>
        public string AuthenticationProfile { get; private set; } = CertificateAuthenticationProfileClassifier.NoEkuExtension;
        /// <summary>Gets the negotiated TLS protocol when <see cref="CaptureTlsDetails"/> is true.</summary>
        public SslProtocols TlsProtocol { get; private set; }
        /// <summary>Indicates if TLS 1.3 was negotiated.</summary>
        public bool Tls13Used { get; private set; }
        /// <summary>Gets the negotiated cipher algorithm.</summary>
        public string CipherAlgorithm { get; private set; } = string.Empty;
        /// <summary>Gets the cipher strength.</summary>
        public int CipherStrength { get; private set; }
        /// <summary>Gets the negotiated cipher suite name.</summary>
        public string CipherSuite { get; private set; } = string.Empty;
        /// <summary>Gets the Diffie-Hellman key size, if used.</summary>
        public int DhKeyBits { get; private set; }
        /// <summary>Enable gathering TLS protocol and cipher information.</summary>
        public bool CaptureTlsDetails { get; set; }
        /// <summary>Enable slower extended HTTPS metadata collection such as revocation, stapling, protocol probes, grade, and CT queries.</summary>
        public bool CaptureExtendedMetadata { get; set; } = true;
        /// <summary>Enable CT lookup even when the rest of extended HTTPS metadata is disabled.</summary>
        public bool CaptureCtMetadata { get; set; }
        /// <summary>Total time budget for certificate-transparency discovery, including retries. Use an infinite timespan to rely on the enclosing analysis or caller budget.</summary>
        public TimeSpan CtLookupTimeout { get; set; } = TimeSpan.FromSeconds(10);
        /// <summary>Whether CT discovery finished within its time budget. False does not establish absence from CT logs.</summary>
        public bool CtLookupComplete { get; private set; }
        /// <summary>Prefer a certificate-only TLS handshake instead of a full HTTP request when the caller only needs certificate evidence.</summary>
        public bool PreferTlsHandshakeOnlyProbe { get; set; }
        /// <summary>Skip certificate revocation checks.</summary>
        public bool SkipRevocation { get; set; }
        /// <summary>Gets a value indicating whether the certificate is present in public CT logs.</summary>
        public bool PresentInCtLogs { get; private set; }

        /// <summary>Collection of CT log entries retrieved for the certificate.</summary>
        public IReadOnlyList<JsonElement> CtLogEntries => _ctLogEntries;

        /// <summary>Optional override to retrieve CT log data for testing.</summary>
        public Func<string, Task<string>>? CtLogQueryOverride { private get; set; }

        /// <summary>CT log API templates. Each entry should contain a {0} placeholder for the SHA-256 fingerprint.</summary>
        public List<string> CtLogApiTemplates => _ctLogAggregator.ApiTemplates;
        /// <summary>Enables Censys certificate discovery source during CT lookups.</summary>
        public bool EnableCensysCtSource { get; set; }
        /// <summary>Censys API identifier used when <see cref="EnableCensysCtSource"/> is true.</summary>
        public string? CensysApiId { get; set; }
        /// <summary>Censys API secret used when <see cref="EnableCensysCtSource"/> is true.</summary>
        public string? CensysApiSecret { get; set; }
        /// <summary>Censys URL template with {0} placeholder for the SHA-256 fingerprint.</summary>
        public string CensysCtApiUrlTemplate {
            get { return _ctLogAggregator.CensysApiUrlTemplate; }
            set { _ctLogAggregator.CensysApiUrlTemplate = value; }
        }
        /// <summary>Enables Shodan certificate discovery source during CT lookups.</summary>
        public bool EnableShodanCtSource { get; set; }
        /// <summary>Shodan API key used when <see cref="EnableShodanCtSource"/> is true.</summary>
        public string? ShodanApiKey { get; set; }
        /// <summary>Shodan URL template with {0} fingerprint and {1} URL-encoded API key placeholders.</summary>
        public string ShodanCtApiUrlTemplate {
            get { return _ctLogAggregator.ShodanApiUrlTemplate; }
            set { _ctLogAggregator.ShodanApiUrlTemplate = value; }
        }
        /// <summary>Discovery sources queried for certificate evidence in the latest CT lookup.</summary>
        public IReadOnlyList<string> CtDiscoverySources => _ctDiscoverySources;
        /// <summary>Template-format errors captured during the latest CT lookup.</summary>
        public IReadOnlyList<string> CtTemplateFormatErrors => _ctTemplateFormatErrors;

        private List<JsonElement> _ctLogEntries = new();
        private volatile string[] _ctDiscoverySources = Array.Empty<string>();
        private volatile string[] _ctTemplateFormatErrors = Array.Empty<string>();
        private CtLogAggregator _ctLogAggregator = new();
        private const string ChainSourceTlsHandshake = "tls-handshake";
        private const string ChainSourceSslStreamBuild = "sslstream-build";
        private const string ChainSourceLocalBuildOnline = "local-build-online";
        private const string ChainSourceLocalBuildNoCheck = "local-build-no-check";

        /// <summary>Structured assessments captured during certificate checks.</summary>
        public List<Assessment> Assessments { get; private set; } = new();

        /// <summary>Coarse web TLS grade.</summary>
        public GradeLevel GradeLevel { get; private set; } = GradeLevel.Unknown;
        /// <summary>Indicates legacy TLS protocol negotiated.</summary>
        public bool LegacyEnabled { get; private set; }
        /// <summary>Indicates if server supports TLS 1.0 during handshake probe.</summary>
        public bool SupportsTls10 { get; private set; }
        /// <summary>Indicates if server supports TLS 1.1 during handshake probe.</summary>
        public bool SupportsTls11 { get; private set; }
        /// <summary>Indicates if server supports TLS 1.2 during handshake probe.</summary>
        public bool SupportsTls12 { get; private set; }
        /// <summary>Indicates if server supports TLS 1.3 during handshake probe.</summary>
        public bool SupportsTls13 { get; private set; }
        /// <summary>Number of SCTs parsed from the certificate's embedded SCT list; zero when the extension is absent or malformed.</summary>
        public int SctCount => SctValidation?.Scts.Count ?? 0;
        /// <summary>Embedded SCT signatures, log states and Chrome/Apple CT policy results; null when the certificate has no SCT list.</summary>
        /// <remarks>SCTs delivered through the TLS extension or stapled OCSP responses are not observed.</remarks>
        public EmbeddedSctValidation? SctValidation { get; private set; }
        /// <summary>Indicates whether the certificate includes TLS Feature (OCSP Must-Staple).</summary>
        public bool OcspMustStaple { get; private set; }
        /// <summary>Indicates whether the server stapled an OCSP response during handshake (best-effort, via OpenSSL probe).</summary>
        public bool? OcspStaplingPresent { get; private set; }

        internal CtLogAggregator CtLogs => _ctLogAggregator;

        internal static IEnumerable<string> ExtractMxHosts(IEnumerable<DnsAnswer> records)
        {
            foreach (DnsAnswer record in records)
            {
                string data = record.Data ?? record.DataRaw;
                if (string.IsNullOrWhiteSpace(data))
                {
                    continue;
                }

                string[] parts = data.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2)
                {
                    string host = parts[1].Trim('.');
                    if (!string.IsNullOrWhiteSpace(host))
                    {
                        yield return host;
                    }
                }
            }
        }

        private async Task AnalyzeUrlCore(string url, int port, InternalLogger logger, CancellationToken cancellationToken) {
            url = EndpointHostNormalizer.FormatUri(EndpointHostNormalizer.WithPort(new Uri(url), port), includeDefaultPort: true);
            Url = url;
            Subject = url;
            bool capturedHandshakeCertificate = false;
            if (ShouldUseTlsHandshakeOnlyProbe()) {
                try {
                    await AnalyzeWithTlsHandshakeOnlyAsync(url, port, cancellationToken).ConfigureAwait(false);
                    if (Certificate != null) {
                        await FinalizeCapturedCertificateAsync(url, port, logger, cancellationToken).ConfigureAwait(false);
                    }
                } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                    throw;
                } catch (Exception ex) {
                    ex = NormalizeProbeException(ex, cancellationToken);
                    IsReachable = false;
                    FailureReason = BuildFailureReason(ex);
                    FailureKind = CertificateFailureClassifier.Classify(ex);
                    logger.WriteErrorCode(CertificateHttpCodes.ConnectFailed, "Exception reaching {0}: {1}", url, BuildFailureLogMessage(ex));
                }

                return;
            }

            bool CaptureServerCertificate(
                System.Security.Cryptography.X509Certificates.X509Certificate? certificate,
                X509Chain? chain,
                SslPolicyErrors policyErrors) {
                if (certificate == null) {
                    return false;
                }

                if (!capturedHandshakeCertificate) {
                    X509Certificate2? loadedLeaf = null;
                    var leaf = chain != null && chain.ChainElements.Count > 0
                        ? chain.ChainElements[0].Certificate
                        : certificate as X509Certificate2;
                    if (leaf == null) {
                        loadedLeaf = CertificateLoaderCompat.LoadCertificate(certificate.Export(X509ContentType.Cert));
                        leaf = loadedLeaf;
                    }
                    try {
                        Certificate = OwnCertificate(CertificateLoaderCompat.Clone(leaf));
                    } finally {
                        loadedLeaf?.Dispose();
                    }

                    Chain.Clear();
                    if (chain != null) {
                        foreach (var element in chain.ChainElements) {
                            Chain.Add(OwnCertificate(CertificateLoaderCompat.Clone(element.Certificate)));
                        }
                    }
                    RecordChainSource(ChainSourceTlsHandshake);
                    IsSelfSigned = IsSelfSignedCertificate(Certificate);
                    SetTrust(policyErrors, chain);
                    ChainValidationPerformed = true;
                    HostnameValidationPerformed = true;
                    HostnameMatch = (policyErrors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
                    capturedHandshakeCertificate = true;
                }
                return true;
            }

#if NET472
            try {
                var originUri = new Uri(url);
                using var originTimeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                originTimeoutSource.CancelAfter(Timeout);
                using var originTcp = await ConnectDirectAsync(originUri.IdnHost, port, originTimeoutSource.Token).ConfigureAwait(false);
                using var originSsl = new SslStream(
                    originTcp.GetStream(),
                    false,
                    static (_, _, _, _) => true);
                await originSsl.AuthenticateAsClientAsync(
                        originUri.IdnHost,
                        null,
                        SslProtocols.None,
                        !SkipRevocation)
                    .WaitWithCancellation(originTimeoutSource.Token)
                    .ConfigureAwait(false);
                // The paired Framework handshake is direct. HTTP can select a
                // proxy independently; collect details through its established route.
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                throw;
            } catch (Exception ex) {
                if (!capturedHandshakeCertificate) {
                    RemoteAddress = null;
                }
                logger.WriteVerbose(
                    "Paired .NET Framework TLS peer capture failed for {0}; continuing with full HTTP analysis: {1}",
                    url,
                    BuildFailureLogMessage(ex));
            }
#endif

            HttpMessageHandler handler;
#if NET8_0_OR_GREATER
            var socketsHandler = new SocketsHttpHandler {
                AllowAutoRedirect = false,
                SslOptions = new SslClientAuthenticationOptions {
                    CertificateRevocationCheckMode = SkipRevocation
                        ? X509RevocationMode.NoCheck
                        : X509RevocationMode.Online,
                    RemoteCertificateValidationCallback = (_, certificate, chain, policyErrors) =>
                        CaptureServerCertificate(certificate, chain, policyErrors)
                }
            };
            socketsHandler.PlaintextStreamFilter = (context, token) => {
                var requestUri = context.InitialRequestMessage.RequestUri;
                var origin = new Uri(url);
                if (requestUri != null && requestUri.IdnHost.Equals(origin.IdnHost, StringComparison.OrdinalIgnoreCase)
                    && requestUri.Port == origin.Port && context.PlaintextStream is SslStream negotiated) {
                    CaptureHttpTlsNegotiation(negotiated, origin, origin.Port);
                }
                return new ValueTask<System.IO.Stream>(context.PlaintextStream);
            };
            socketsHandler.ConnectCallback = async (context, token) => {
                bool captureOriginAddress = context.InitialRequestMessage.RequestUri is Uri requestUri &&
                    IsOriginTransportEndpoint(context.DnsEndPoint, requestUri);
                TcpClient tcp = await ConnectDirectAsync(
                        context.DnsEndPoint.Host,
                        context.DnsEndPoint.Port,
                        token,
                        captureRemoteAddress: captureOriginAddress)
                    .ConfigureAwait(false);
                return tcp.GetStream();
            };
            handler = socketsHandler;
#else
            var httpClientHandler = new HttpClientHandler {
                AllowAutoRedirect = false,
                CheckCertificateRevocationList = !SkipRevocation
            };
            httpClientHandler.ServerCertificateCustomValidationCallback = (_, certificate, chain, policyErrors) =>
                CaptureServerCertificate(certificate, chain, policyErrors);
            handler = httpClientHandler;
#endif
            using (handler) {
                using (var client = new HttpClient(handler, disposeHandler: false)) {
                    client.Timeout = Timeout;
                    try {
#if NET8_0_OR_GREATER
                        using HttpResponseMessage response = await SendWithRedirectEvidenceAsync(client, new Uri(url), cancellationToken).ConfigureAwait(false);
                        IsReachable = response.IsSuccessStatusCode;
                        ProtocolVersion = response.Version;
                        Http3Supported = response.Version >= HttpVersion.Version30;
                        Http2Supported = response.Version >= HttpVersion.Version20;
#else
                        using HttpResponseMessage response = await SendWithRedirectEvidenceAsync(client, new Uri(url), cancellationToken).ConfigureAwait(false);
                        IsReachable = response.IsSuccessStatusCode;
                        ProtocolVersion = response.Version;
                        Http2Supported = response.Version.Major >= 2;
                        Http3Supported = false;
#endif
                        if (Certificate == null && Http3Supported) {
                            CancellationTokenSource? timeoutCts = null;
                            try {
                                var uri = new Uri(url);
                                timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                                timeoutCts.CancelAfter(Timeout);
                                using var tcp = await ConnectDirectAsync(
                                        uri.IdnHost,
                                        port,
                                        timeoutCts.Token,
                                        captureRemoteAddress: false)
                                    .ConfigureAwait(false);
                                using var ssl = new SslStream(tcp.GetStream(), false, (sender, certificate, chain, errors) => {
                                    HostnameMatch = (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
                                    HostnameValidationPerformed = ChainValidationPerformed = true;
                                    SetTrust(errors, chain);
                                    return IsValid;
                                });
                                await ssl.AuthenticateAsClientAsync(uri.IdnHost, null, SslProtocols.None, !SkipRevocation).WaitWithCancellation(timeoutCts.Token);
                                CaptureTlsNegotiation(ssl);
                                if (ssl.RemoteCertificate is X509Certificate2 cert) {
                                    Certificate = OwnCertificate(CertificateLoaderCompat.Clone(cert));
                                    using var xchain = new X509Chain();
                                    xchain.Build(cert);
                                    Chain.Clear();
                                    foreach (var element in xchain.ChainElements) {
                                        Chain.Add(OwnCertificate(CertificateLoaderCompat.Clone(element.Certificate)));
                                    }
                                    RecordChainSource(ChainSourceSslStreamBuild);
                                    IsSelfSigned = IsSelfSignedCertificate(Certificate);
                                }
                            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                                throw;
                            } catch (Exception ex) {
                                ex = NormalizeProbeException(ex, cancellationToken, timeoutCts);
                                logger.WriteErrorCode(CertificateHttpCodes.FetchFailed, "Error retrieving certificate for {0}: {1}", url, ex.ToString());
                            } finally {
                                timeoutCts?.Dispose();
                            }
                        }
                        if (Certificate != null) {
                            await FinalizeCapturedCertificateAsync(url, port, logger, cancellationToken).ConfigureAwait(false);
                        }
                    } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                        throw;
                    } catch (Exception ex) {
                        ex = NormalizeProbeException(ex, cancellationToken);
                        IsReachable = false;
                        FailureReason = BuildFailureReason(ex);
                        FailureKind = CertificateFailureClassifier.Classify(ex);
                        logger.WriteErrorCode(CertificateHttpCodes.ConnectFailed, "Exception reaching {0}: {1}", url, BuildFailureLogMessage(ex));
                        if (_redirectTargetFailed && Certificate != null) {
                            // The site itself answered and showed its certificate; only the page it points to failed.
                            try {
                                await FinalizeCapturedCertificateAsync(url, port, logger, cancellationToken).ConfigureAwait(false);
                            } catch (Exception detail) when (detail is not OperationCanceledException || !cancellationToken.IsCancellationRequested) {
                                logger.WriteVerbose("Not every detail of the certificate of {0} could be read: {1}", url, detail.Message);
                            }
                        }
                    }
                }
            }
        }

        private bool _redirectTargetFailed;

        internal bool ShouldUseTlsHandshakeOnlyProbe()
        {
            return PreferTlsHandshakeOnlyProbe && !CaptureExtendedMetadata && !CaptureTlsDetails;
        }

        private async Task AnalyzeWithTlsHandshakeOnlyAsync(string url, int port, CancellationToken cancellationToken)
        {
            var uri = new Uri(url);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(Timeout);
            using var tcp = await ConnectDirectAsync(uri.IdnHost, port, timeoutCts.Token).ConfigureAwait(false);
            using var ssl = new SslStream(
                tcp.GetStream(),
                false,
                (sender, certificate, chain, errors) =>
                {
                    HostnameMatch = (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
                    SetTrust(errors, chain);
                    ChainValidationPerformed = true;
                    HostnameValidationPerformed = true;
                    return true;
                });
            await ssl.AuthenticateAsClientAsync(uri.IdnHost, null, SslProtocols.None, !SkipRevocation)
                .WaitWithCancellation(timeoutCts.Token)
                .ConfigureAwait(false);
            CaptureTlsNegotiation(ssl);

            IsReachable = true;
            if (ssl.RemoteCertificate == null)
            {
                return;
            }

            Certificate = OwnCertificate(CertificateLoaderCompat.LoadCertificate(ssl.RemoteCertificate.Export(X509ContentType.Cert)));
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = SkipRevocation ? X509RevocationMode.NoCheck : X509RevocationMode.Online;
            chain.Build(Certificate);
            Chain.Clear();
            foreach (X509ChainElement element in chain.ChainElements)
            {
                Chain.Add(OwnCertificate(CertificateLoaderCompat.Clone(element.Certificate)));
            }

            RecordChainSource(ChainSourceSslStreamBuild);
            IsSelfSigned = IsSelfSignedCertificate(Certificate);
        }

        internal async Task<TcpClient> ConnectDirectAsync(
            string host,
            int port,
            CancellationToken cancellationToken,
            bool captureRemoteAddress = true) {
            if (OutboundAddressResolver == null) {
                var client = TcpClientFactory(AddressFamily.Unspecified);
                try {
                    await client.ConnectAsync(host, port).WaitWithCancellation(cancellationToken).ConfigureAwait(false);
                    if (captureRemoteAddress) {
                        CaptureRemoteAddress(client);
                    }
                    return client;
                } catch {
                    client.Dispose();
                    throw;
                }
            }

            var addresses = await OutboundAddressResolver(host, cancellationToken).ConfigureAwait(false)
                ?? Array.Empty<IPAddress>();
            Exception? lastError = null;
            foreach (IPAddress? candidate in addresses) {
                if (candidate == null) {
                    continue;
                }
                IPAddress address = candidate.IsIPv4MappedToIPv6 ? candidate.MapToIPv4() : candidate;
                var client = TcpClientFactory(address.AddressFamily);
                try {
                    await client.ConnectAsync(address, port).WaitWithCancellation(cancellationToken).ConfigureAwait(false);
                    if (captureRemoteAddress) {
                        CaptureRemoteAddress(client);
                    }
                    return client;
                } catch (OperationCanceledException) {
                    client.Dispose();
                    throw;
                } catch (Exception ex) {
                    lastError = ex;
                    client.Dispose();
                }
            }
            throw new SocketException(lastError is SocketException socketError ? socketError.ErrorCode : (int)SocketError.HostUnreachable);
        }

#if NET8_0_OR_GREATER
        internal static bool IsOriginTransportEndpoint(DnsEndPoint connectionEndpoint, Uri requestUri) {
            if (connectionEndpoint == null || requestUri == null) {
                return false;
            }
            return connectionEndpoint.Port == requestUri.Port &&
                   string.Equals(
                       EndpointHostNormalizer.Normalize(connectionEndpoint.Host, lowercase: true),
                       EndpointHostNormalizer.Normalize(requestUri.DnsSafeHost, lowercase: true),
                       StringComparison.OrdinalIgnoreCase);
        }
#endif

        private void CaptureRemoteAddress(TcpClient client) {
            if (client.Client.RemoteEndPoint is IPEndPoint endpoint) {
                RemoteAddress = endpoint.Address.IsIPv4MappedToIPv6
                    ? endpoint.Address.MapToIPv4()
                    : endpoint.Address;
            }
        }

        internal async Task<HttpResponseMessage> SendWithRedirectEvidenceAsync(
            HttpClient client,
            Uri initialUri,
            CancellationToken cancellationToken) {
            if (client == null) {
                throw new ArgumentNullException(nameof(client));
            }
            if (initialUri == null) {
                throw new ArgumentNullException(nameof(initialUri));
            }

            const int maxRedirects = 10;
            int followedRedirects = 0;
            Uri currentUri = initialUri;
            IPAddress? originRemoteAddress = null;
            bool capturedOriginRemoteAddress = false;
            _redirectTargetFailed = false;
            using var redirectTimeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (client.Timeout != System.Threading.Timeout.InfiniteTimeSpan) {
                redirectTimeoutSource.CancelAfter(client.Timeout);
            }
            try {
                while (true) {
                    using var request = new HttpRequestMessage(HttpMethod.Get, currentUri);
                    request.Headers.TryAddWithoutValidation("User-Agent", SharedHttpClient.UserAgent);
#if NET8_0_OR_GREATER
                    request.Version = HttpVersion.Version30;
                    request.VersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
#endif
                    HttpResponseMessage response = await client.SendAsync(
                            request,
                            HttpCompletionOption.ResponseHeadersRead,
                            redirectTimeoutSource.Token)
                        .ConfigureAwait(false);
                    if (!capturedOriginRemoteAddress) {
                        originRemoteAddress = RemoteAddress;
                        capturedOriginRemoteAddress = true;
                    }
                    if (!TryResolveRedirectTarget(response, currentUri, out Uri? redirectUri) || redirectUri == null) {
                        return response;
                    }
                    if (followedRedirects >= maxRedirects) {
                        response.Dispose();
                        throw new HttpRequestException($"The HTTP redirect limit of {maxRedirects} was exceeded.");
                    }

                    CaptureRedirectTarget(redirectUri, currentUri);
                    if (string.Equals(currentUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(redirectUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)) {
                        response.Dispose();
                        throw new HttpRequestException(
                            $"HTTPS redirect downgrade to HTTP is not allowed: '{currentUri}' -> '{redirectUri}'.");
                    }

                    followedRedirects++;
                    response.Dispose();
                    currentUri = redirectUri;
                }
            } catch when (capturedOriginRemoteAddress) {
                _redirectTargetFailed = true;
                throw;
            } finally {
                if (capturedOriginRemoteAddress) {
                    RemoteAddress = originRemoteAddress;
                }
            }
        }

        private static bool TryResolveRedirectTarget(
            HttpResponseMessage response,
            Uri currentUri,
            out Uri? redirectUri) {
            redirectUri = null;
            int statusCode = (int)response.StatusCode;
            if (statusCode != 300 && statusCode != 301 && statusCode != 302 && statusCode != 303 && statusCode != 307 && statusCode != 308) {
                return false;
            }

            Uri? location = response.Headers.Location;
            if (location == null) {
                return false;
            }
            redirectUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
            return string.Equals(redirectUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(redirectUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        }

        private void CaptureRedirectTarget(Uri? uri, Uri? sourceUri) {
            if (uri == null || sourceUri == null ||
                string.Equals(uri.IdnHost, sourceUri.IdnHost, StringComparison.OrdinalIgnoreCase)) {
                return;
            }
            RedirectTargets.Add(EndpointHostNormalizer.FormatUriHost(uri));
        }

        internal static Exception NormalizeProbeException(
            Exception exception,
            CancellationToken callerCancellationToken,
            CancellationTokenSource? probeTimeoutSource = null)
        {
            if (exception == null) {
                throw new ArgumentNullException(nameof(exception));
            }

            if (callerCancellationToken.IsCancellationRequested) {
                return exception;
            }

            bool timeoutTriggered = probeTimeoutSource?.IsCancellationRequested == true;
            if (!timeoutTriggered &&
                exception is not TaskCanceledException &&
                exception is not OperationCanceledException) {
                return exception;
            }

            if (timeoutTriggered ||
                exception is TaskCanceledException ||
                exception is OperationCanceledException) {
                return new TimeoutException("The request timed out.", exception);
            }

            return exception;
        }

        internal static string? BuildFailureReason(Exception? exception)
        {
            if (exception == null)
            {
                return null;
            }

            var parts = new List<string>();
            bool timeoutMarkerPresent = false;
            Exception? current = exception;
            while (current != null)
            {
                string message = current.Message?.Trim() ?? string.Empty;
                bool suppressGenericCancellationMessage =
                    timeoutMarkerPresent &&
                    (current is TaskCanceledException || current is OperationCanceledException) &&
                    IsGenericCancellationMessage(message);
                if (!suppressGenericCancellationMessage &&
                    !string.IsNullOrWhiteSpace(message) &&
                    !parts.Any(existing => string.Equals(existing, message, StringComparison.OrdinalIgnoreCase)))
                {
                    parts.Add(message);
                }

                if (current is SocketException socketException)
                {
                    string socketCode = "SocketError:" + socketException.SocketErrorCode;
                    if (!parts.Any(existing => string.Equals(existing, socketCode, StringComparison.OrdinalIgnoreCase)))
                    {
                        parts.Add(socketCode);
                    }
                }

#if NET8_0_OR_GREATER
                if (current is HttpRequestException httpRequestException)
                {
                    string requestErrorMarker = "HttpRequestError:" + httpRequestException.HttpRequestError;
                    if (!parts.Any(existing => string.Equals(existing, requestErrorMarker, StringComparison.OrdinalIgnoreCase)))
                    {
                        parts.Add(requestErrorMarker);
                    }

                    if (httpRequestException.StatusCode.HasValue)
                    {
                        string statusCode = "HttpStatus:" + (int)httpRequestException.StatusCode.Value;
                        if (!parts.Any(existing => string.Equals(existing, statusCode, StringComparison.OrdinalIgnoreCase)))
                        {
                            parts.Add(statusCode);
                        }
                    }
                }
#endif

                if (current is TimeoutException)
                {
                    const string timeoutMarker = "FailureKind:Timeout";
                    if (!parts.Any(existing => string.Equals(existing, timeoutMarker, StringComparison.OrdinalIgnoreCase)))
                    {
                        parts.Add(timeoutMarker);
                    }

                    timeoutMarkerPresent = true;
                }

                if (!timeoutMarkerPresent &&
                    (current is TaskCanceledException ||
                     current is OperationCanceledException))
                {
                    const string cancelledMarker = "FailureKind:Cancelled";
                    if (!parts.Any(existing => string.Equals(existing, cancelledMarker, StringComparison.OrdinalIgnoreCase)))
                    {
                        parts.Add(cancelledMarker);
                    }
                }

                current = current.InnerException;
            }

            CertificateFailureKind failureKind = CertificateFailureClassifier.Classify(exception);
            if (failureKind != CertificateFailureKind.None &&
                failureKind != CertificateFailureKind.Unknown)
            {
                string marker = CertificateFailureClassifier.ToMarker(failureKind);
                if (!parts.Any(existing => string.Equals(existing, marker, StringComparison.OrdinalIgnoreCase)))
                {
                    parts.Add(marker);
                }
            }

            return parts.Count == 0 ? exception.GetType().Name : string.Join(" | ", parts);
        }

        private static bool IsGenericCancellationMessage(string? message)
        {
            if (string.IsNullOrWhiteSpace(message))
            {
                return false;
            }

            string normalized = message?.Trim() ?? string.Empty;
            return string.Equals(normalized, "A task was canceled.", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(normalized, "The operation was canceled.", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(normalized, "Operation canceled.", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool ShouldLogConnectivityFailureAsSummary(Exception? exception)
        {
            Exception? current = exception;
            while (current != null)
            {
                if (current is SocketException ||
                    current is TimeoutException ||
                    current is TaskCanceledException ||
                    current is OperationCanceledException ||
                    current is AuthenticationException)
                {
                    return true;
                }

#if NET8_0_OR_GREATER
                if (current is HttpRequestException)
                {
                    return true;
                }
#endif

                current = current.InnerException;
            }

            return false;
        }

        internal static string BuildFailureLogMessage(Exception? exception)
        {
            if (exception == null)
            {
                return string.Empty;
            }

            if (ShouldLogConnectivityFailureAsSummary(exception))
            {
                return BuildFailureReason(exception) ?? exception.Message ?? exception.GetType().Name;
            }

            return exception.ToString();
        }

        /// <summary>
        /// Standalone version to check the website certificate.
        /// </summary>
        /// <param name="url">The URL. If no scheme is provided, "https://" will be prepended.</param>
        /// <param name="port">The port.</param>
        /// <param name="cancellationToken">Cancellation token to stop the operation.</param>
        /// <returns>The populated <see cref="CertificateAnalysis"/> instance.</returns>
        public static async Task<CertificateAnalysis> CheckWebsiteCertificate(string url, int port = 443, CancellationToken cancellationToken = default) {
            if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) {
                url = $"https://{url}";
            }
            var analysis = new CertificateAnalysis();
            await analysis.AnalyzeUrl(url, port, new InternalLogger(), cancellationToken);
            return analysis;
        }

        /// <summary>
        /// Checks certificates for multiple URLs concurrently.
        /// </summary>
        /// <param name="urls">The URLs. If no scheme is provided, "https://" will be prepended.</param>
        /// <param name="port">The port.</param>
        /// <param name="cancellationToken">Cancellation token to stop the operation.</param>
        /// <returns>List of populated <see cref="CertificateAnalysis"/> instances.</returns>
        public static async Task<IReadOnlyList<CertificateAnalysis>> CheckWebsiteCertificates(IEnumerable<string> urls, int port = 443, CancellationToken cancellationToken = default) {
            var tasks = urls.Select(u => CheckWebsiteCertificate(u, port, cancellationToken));
            return await Task.WhenAll(tasks).ConfigureAwait(false);
        }

        private void PopulateSubjectAlternativeNames() {
            SubjectAlternativeNames.Clear();
            WildcardSubdomains.Clear();
            IsWildcardCertificate = false;
            SecuresUnrelatedHosts = false;

            if (Certificate == null) {
                return;
            }

            var parser = new X509CertificateParser();
            var bcCert = parser.ReadCertificate(Certificate.RawData);
            var sanExt = bcCert.GetExtensionValue(X509Extensions.SubjectAlternativeName);
            if (sanExt != null) {
                var names = GeneralNames.GetInstance(Asn1Object.FromByteArray(sanExt.GetOctets()));
                foreach (var gn in names.GetNames()) {
                    if (gn.TagNo == GeneralName.DnsName) {
                        var dns = DerIA5String.GetInstance(gn.Name).GetString();
                        SubjectAlternativeNames.Add(dns);
                    }
                }
            }

            var cn = Certificate.GetNameInfo(X509NameType.DnsName, false);
            if (!string.IsNullOrWhiteSpace(cn) && !SubjectAlternativeNames.Contains(cn)) {
                SubjectAlternativeNames.Add(cn);
            }

            var wildcards = new List<string>();
            foreach (var name in SubjectAlternativeNames) {
                if (name.StartsWith("*.", StringComparison.Ordinal)) {
                    wildcards.Add(name);
                }
            }

            foreach (var wc in wildcards) {
                var baseDomain = wc.Substring(2);
                var matches = new List<string>();
                foreach (var n in SubjectAlternativeNames) {
                    if (!n.Equals(wc, StringComparison.OrdinalIgnoreCase) && n.EndsWith('.' + baseDomain, StringComparison.OrdinalIgnoreCase)) {
                        if (!matches.Contains(n)) {
                            matches.Add(n);
                        }
                    }
                }
                WildcardSubdomains[wc] = matches;
            }

            IsWildcardCertificate = WildcardSubdomains.Count > 0;

            var baseDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var name in SubjectAlternativeNames) {
                var parts = name.Split('.');
                if (parts.Length >= 2) {
                    var baseDom = parts[parts.Length - 2] + "." + parts[parts.Length - 1];
                    baseDomains.Add(baseDom);
                } else {
                    baseDomains.Add(name);
                }
            }
            SecuresUnrelatedHosts = baseDomains.Count > 1 && SubjectAlternativeNames.Count > 5;
        }

    }
}
