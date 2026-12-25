using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Text.Json;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Net;

namespace DomainDetective {
    /// <summary>
    /// Performs a collection of DNS and security related checks for a domain.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    public partial class DomainHealthCheck : Settings, IDisposable {
        private PublicSuffixList _publicSuffixList;
        private const string DefaultPublicSuffixListUrl = "https://publicsuffix.org/list/public_suffix_list.dat";

        /// <summary>
        /// Serialization settings used when persisting analysis data.
        /// </summary>
        public static readonly JsonSerializerOptions JsonOptions = Helpers.JsonOptions.Default;

        /// <summary>Factory used to obtain <see cref="HttpClient"/> instances.</summary>
        public IHttpClientFactory HttpClientFactory { get; set; } = new SharedHttpClient();

        /// <summary>
        /// Indicates whether the last verified domain is itself a public suffix.
        /// </summary>
        public bool IsPublicSuffix { get; private set; }


        /// <summary>
        /// Gets the dmarc analysis.
        /// </summary>
        /// <value>
        /// The dmarc analysis.
        /// </value>
        public DmarcAnalysis DmarcAnalysis { get; private set; } = new DmarcAnalysis();

        /// <summary>
        /// Gets the SPF analysis.
        /// </summary>
        /// <value>
        /// The SPF analysis.
        /// </value>
        public SpfAnalysis SpfAnalysis { get; private set; }

        /// <summary>
        /// Gets the DKIM analysis.
        /// </summary>
        /// <value>Results of DKIM validation.</value>
        public DkimAnalysis DKIMAnalysis { get; private set; } = new DkimAnalysis();

        /// <summary>
        /// Gets the MX record analysis.
        /// </summary>
        /// <value>Details about mail exchanger configuration.</value>
        public MXAnalysis MXAnalysis { get; private set; }

        /// <summary>
        /// Gets the reverse DNS analysis for MX hosts.
        /// </summary>
        /// <value>PTR lookup results for mail exchangers.</value>
        public ReverseDnsAnalysis ReverseDnsAnalysis { get; private set; } = new ReverseDnsAnalysis();

        /// <summary>Gets the forward-confirmed reverse DNS analysis.</summary>
        /// <value>Results verifying PTR hostnames resolve back to their IP.</value>
        public FCrDnsAnalysis FcrDnsAnalysis { get; private set; } = new FCrDnsAnalysis();

        /// <summary>
        /// Gets the CAA analysis.
        /// </summary>
        /// <value>Certificate authority authorization results.</value>
        public CAAAnalysis CAAAnalysis { get; private set; } = new CAAAnalysis();

        /// <summary>
        /// Gets the NS analysis.
        /// </summary>
        /// <value>Name server configuration results.</value>
        public NSAnalysis NSAnalysis { get; private set; } = new NSAnalysis();

        /// <summary>
        /// Gets the DANE analysis.
        /// </summary>
        /// <value>DANE records and validation output.</value>
        public DANEAnalysis DaneAnalysis { get; private set; } = new DANEAnalysis();
        /// <summary>Optional override for DNS queries used by DANE checks.</summary>
        public Func<string, DnsRecordType, Task<DnsAnswer[]>>? DaneDnsOverride { get; set; }
        /// <summary>Optional certificate/DNSSEC evidence provider used to validate DANE associations.</summary>
        public Func<string, int, CancellationToken, Task<DaneCertificateEvidence?>>? DaneCertificateEvidenceOverride { get; set; }
        /// <summary>Optional resolver that restricts direct outbound connections to approved addresses.</summary>
        public Func<string, CancellationToken, Task<IReadOnlyList<IPAddress>>>? OutboundAddressResolver { get; set; }

        /// <summary>
        /// Gets the SMIMEA analysis.
        /// </summary>
        /// <value>SMIMEA records and validation output.</value>
        public SMIMEAAnalysis SmimeaAnalysis { get; private set; } = new SMIMEAAnalysis();

        /// <summary>Gets the email address validation analysis.</summary>
        /// <value>Syntax/DNS/SMTP checks for a mailbox.</value>
        public EmailAddressValidationAnalysis EmailAddressValidationAnalysis { get; private set; } = new EmailAddressValidationAnalysis();

        /// <summary>
        /// Gets the DNS block list analysis.
        /// </summary>
        /// <value>DNSBL lookup results.</value>
        public DNSBLAnalysis DNSBLAnalysis { get; private set; }

        /// <summary>
        /// Gets the DNSSEC analysis.
        /// </summary>
        /// <value>Information about DNSSEC chain validity.</value>
        public DnsSecAnalysis DnsSecAnalysis { get; private set; } = new DnsSecAnalysis();

        /// <summary>
        /// Gets the MTA-STS analysis.
        /// </summary>
        /// <value>SMTP MTA-STS policy results.</value>
        public MTASTSAnalysis MTASTSAnalysis { get; private set; } = new MTASTSAnalysis();

        // Settings properties moved to DomainHealthCheck.Settings.cs

        /// <summary>
        /// Gets the TLS certificate analysis.
        /// </summary>
        /// <value>Results of certificate checks.</value>
        public CertificateAnalysis CertificateAnalysis { get; private set; } = new CertificateAnalysis();

        /// <summary>
        /// Gets the security.txt analysis.
        /// </summary>
        /// <value>Information from discovered security.txt files.</value>
        public SecurityTXTAnalysis SecurityTXTAnalysis { get; private set; } = new SecurityTXTAnalysis();

        /// <summary>
        /// Gets the robots.txt analysis.
        /// </summary>
        /// <value>Information parsed from robots.txt.</value>
        public RobotsTxtAnalysis RobotsTxtAnalysis { get; private set; } = new RobotsTxtAnalysis();

        /// <summary>
        /// Gets the SOA analysis.
        /// </summary>
        /// <value>Start of authority record details.</value>
        public SOAAnalysis SOAAnalysis { get; private set; } = new SOAAnalysis();

        /// <summary>
        /// Gets the WHOIS analysis.
        /// </summary>
        /// <value>Parsed WHOIS information.</value>
        public WhoisAnalysis WhoisAnalysis { get; private set; } = new WhoisAnalysis();

        /// <summary>
        /// Gets the RDAP analysis.
        /// </summary>
        /// <value>Registration data from RDAP.</value>
        public RdapAnalysis RdapAnalysis { get; private set; } = new RdapAnalysis();

        /// <summary>
        /// Gets the zone transfer analysis.
        /// </summary>
        /// <value>AXFR test results per name server.</value>
        public ZoneTransferAnalysis ZoneTransferAnalysis { get; private set; } = new ZoneTransferAnalysis();

        /// <summary>
        /// Gets the open relay analysis.
        /// </summary>
        /// <value>SMTP relay test results.</value>
        public OpenRelayAnalysis OpenRelayAnalysis { get; private set; } = new OpenRelayAnalysis();

        /// <summary>
        /// Gets the open resolver analysis.
        /// </summary>
        /// <value>Recursive query test results.</value>
        public OpenResolverAnalysis OpenResolverAnalysis { get; private set; } = new OpenResolverAnalysis();

        /// <summary>
        /// Gets the STARTTLS analysis.
        /// </summary>
        /// <value>Information from STARTTLS negotiations.</value>
        public STARTTLSAnalysis StartTlsAnalysis { get; private set; } = new STARTTLSAnalysis();

        /// <summary>
        /// Gets the SMTP TLS analysis.
        /// </summary>
        /// <value>Results of SMTP TLS capability checks.</value>
        public SMTPTLSAnalysis SmtpTlsAnalysis { get; private set; } = new SMTPTLSAnalysis();

        /// <summary>
        /// Gets the IMAP TLS analysis.
        /// </summary>
        /// <value>Results of IMAP TLS capability checks.</value>
        public IMAPTLSAnalysis ImapTlsAnalysis { get; private set; } = new IMAPTLSAnalysis();

        /// <summary>
        /// Gets the POP3 TLS analysis.
        /// </summary>
        /// <value>Results of POP3 TLS capability checks.</value>
        public POP3TLSAnalysis Pop3TlsAnalysis { get; private set; } = new POP3TLSAnalysis();

        /// <summary>
        /// Gets the SMTP banner analysis.
        /// </summary>
        /// <value>Initial greetings from SMTP servers.</value>
        public SMTPBannerAnalysis SmtpBannerAnalysis { get; private set; } = new SMTPBannerAnalysis();

        /// <summary>
        /// Gets the mail latency analysis.
        /// </summary>
        /// <value>Connection and banner timing results.</value>
        public MailLatencyAnalysis MailLatencyAnalysis { get; private set; } = new MailLatencyAnalysis();

        /// <summary>
        /// Gets the SMTP AUTH analysis.
        /// </summary>
        /// <value>Advertised authentication mechanisms.</value>
        public SmtpAuthAnalysis SmtpAuthAnalysis { get; private set; } = new SmtpAuthAnalysis();

        /// <summary>
        /// Gets the TLSRPT analysis.
        /// </summary>
        /// <value>Reports about TLS failures.</value>
        public TLSRPTAnalysis TLSRPTAnalysis { get; private set; } = new TLSRPTAnalysis();

        /// <summary>
        /// Gets the BIMI analysis.
        /// </summary>
        /// <value>Brand Indicators for Message Identification results.</value>
        public BimiAnalysis BimiAnalysis { get; private set; } = new BimiAnalysis();

        /// <summary>
        /// Gets the identity provider information analysis.
        /// </summary>
        /// <value>OIDC discovery and GetUserRealm results.</value>
        public IdpInfoAnalysis IdpInfoAnalysis { get; private set; } = new IdpInfoAnalysis();

        /// <summary>
        /// Gets the Microsoft 365 aggregate analysis.
        /// </summary>
        /// <value>Typed Microsoft 365 tenant, service, and DNS application hints.</value>
        public Microsoft365TenantAnalysis Microsoft365TenantAnalysis { get; private set; } = new Microsoft365TenantAnalysis();

        /// <summary>
        /// Gets the apex address (A/AAAA) analysis.
        /// </summary>
        /// <value>Results of apex A/AAAA lookups.</value>
        public ApexAddressAnalysis ApexAddressAnalysis { get; private set; } = new ApexAddressAnalysis();

        /// <summary>
        /// Gets the Autodiscover analysis.
        /// </summary>
        /// <value>Results of Autodiscover related checks.</value>
        public AutodiscoverAnalysis AutodiscoverAnalysis { get; private set; } = new AutodiscoverAnalysis();

        /// <summary>
        /// Gets the Autodiscover HTTP analysis.
        /// </summary>
        /// <value>Results of Autodiscover endpoint checks.</value>
        public AutodiscoverHttpAnalysis AutodiscoverHttpAnalysis { get; private set; } = new AutodiscoverHttpAnalysis();

        /// <summary>
        /// Gets the HTTP analysis.
        /// </summary>
        /// <value>HTTP endpoint validation results.</value>
        public HttpAnalysis HttpAnalysis { get; private set; } = new HttpAnalysis();

        /// <summary>Plain HTTP evidence collected by a combined run when requested in its execution options.</summary>
        public HttpAnalysis PlainHttpAnalysis { get; private set; } = new HttpAnalysis();

        /// <summary>
        /// Gets the HPKP analysis.
        /// </summary>
        /// <value>Deprecated HTTP public key pinning information.</value>
        public HPKPAnalysis HPKPAnalysis { get; private set; } = new HPKPAnalysis();

        /// <summary>
        /// Gets the contact TXT analysis.
        /// </summary>
        /// <value>Parsed contact information.</value>
        public ContactInfoAnalysis ContactInfoAnalysis { get; private set; } = new ContactInfoAnalysis();

        /// <summary>
        /// Gets the message header analysis.
        /// </summary>
        /// <value>Details parsed from message headers.</value>
        public MessageHeaderAnalysis MessageHeaderAnalysis { get; private set; } = new MessageHeaderAnalysis();

        /// <summary>
        /// Gets the ARC header analysis.
        /// </summary>
        /// <value>Results from ARC chain validation.</value>
        public ARCAnalysis ArcAnalysis { get; private set; } = new ARCAnalysis();

        /// <summary>
        /// Gets the dangling CNAME analysis.
        /// </summary>
        /// <value>Information about unresolved CNAME targets.</value>
        public DanglingCnameAnalysis DanglingCnameAnalysis { get; private set; } = new DanglingCnameAnalysis();

        /// <summary>Gets DNS TTL analysis.</summary>
        /// <value>Information about record TTL values.</value>
        public DnsTtlAnalysis DnsTtlAnalysis { get; private set; } = new DnsTtlAnalysis();

        /// <summary>
        /// Gets the port availability analysis.
        /// </summary>
        /// <value>TCP port connectivity results.</value>
        public PortAvailabilityAnalysis PortAvailabilityAnalysis { get; private set; } = new PortAvailabilityAnalysis();

        /// <summary>Gets the port scan analysis.</summary>
        /// <value>Open port results.</value>
        public PortScanAnalysis PortScanAnalysis { get; private set; } = new PortScanAnalysis();

        /// <summary>Gets the SNMP analysis.</summary>
        /// <value>Results from SNMP service checks.</value>
        public SnmpAnalysis SnmpAnalysis { get; private set; } = new SnmpAnalysis();

        /// <summary>Gets the IP neighbor analysis.</summary>
        /// <value>Domains sharing the same IP address.</value>
        public IPNeighborAnalysis IPNeighborAnalysis { get; private set; } = new IPNeighborAnalysis();

        /// <summary>Gets the RPKI analysis.</summary>
        /// <value>Origin validation results.</value>
        public RPKIAnalysis RpkiAnalysis { get; private set; } = new RPKIAnalysis();

        /// <summary>Gets the DNS tunneling analysis.</summary>
        /// <value>Possible tunneling activities.</value>
        public DnsTunnelingAnalysis DnsTunnelingAnalysis { get; private set; } = new DnsTunnelingAnalysis();

        /// <summary>Gets the typosquatting analysis.</summary>
        /// <value>Potential look-alike domains.</value>
        public TyposquattingAnalysis TyposquattingAnalysis { get; private set; } = new TyposquattingAnalysis();

        /// <summary>Gets the threat intelligence analysis.</summary>
        /// <value>Results from reputation services.</value>
        public ThreatIntelAnalysis ThreatIntelAnalysis { get; private set; } = new ThreatIntelAnalysis();

        /// <summary>Gets the threat feed analysis.</summary>
        /// <value>Results from external threat feeds.</value>
        public ThreatFeedAnalysis ThreatFeedAnalysis { get; private set; } = new ThreatFeedAnalysis();

        /// <summary>Gets the wildcard DNS analysis.</summary>
        /// <value>Results of wildcard detection.</value>
        public WildcardDnsAnalysis WildcardDnsAnalysis { get; private set; } = new WildcardDnsAnalysis();

        /// <summary>Gets the EDNS support analysis.</summary>
        /// <value>Information about EDNS capabilities.</value>
        public EdnsSupportAnalysis EdnsSupportAnalysis { get; private set; } = new EdnsSupportAnalysis();

        /// <summary>Gets the DNS amplification posture analysis.</summary>
        /// <value>Open recursion + EDNS + bounded large-answer probes.</value>
        public DnsAmplificationAnalysis DnsAmplificationAnalysis { get; private set; } = new DnsAmplificationAnalysis();

        /// <summary>Gets the DNS over TLS (DoT) support analysis.</summary>
        /// <value>Port 853/TLS probe results for authoritative name servers.</value>
        public DnsOverTlsAnalysis DnsOverTlsAnalysis { get; private set; } = new DnsOverTlsAnalysis();

        /// <summary>Gets the flattening service analysis.</summary>
        /// <value>Information about CNAME flattening services.</value>
        public FlatteningServiceAnalysis FlatteningServiceAnalysis { get; private set; } = new FlatteningServiceAnalysis();

        /// <summary>Gets the takeover CNAME analysis.</summary>
        /// <value>Information about risky cloud provider aliases.</value>
        public TakeoverCnameAnalysis TakeoverCnameAnalysis { get; private set; } = new TakeoverCnameAnalysis();

        /// <summary>Gets the directory exposure analysis.</summary>
        /// <value>Results of exposed directory checks.</value>
        public DirectoryExposureAnalysis DirectoryExposureAnalysis { get; private set; } = new DirectoryExposureAnalysis();
        /// <summary>Gets the DNS Health analysis.</summary>
        public DnsHealthAnalysis DnsHealthAnalysis { get; private set; } = new DnsHealthAnalysis();

        /// <summary>Gets the NTP analysis.</summary>
        /// <value>Clock information from NTP servers.</value>
        public NtpAnalysis NtpAnalysis { get; private set; } = new NtpAnalysis();

        /// <summary>Gets the static web scan analysis.</summary>
        /// <value>Results of static (non-browser) web scanning.</value>
        public WebStaticScanAnalysis WebStaticScanAnalysis { get; private set; } = new WebStaticScanAnalysis();

        /// <summary>Gets the agent readiness analysis.</summary>
        /// <value>AI crawler and agent-facing discovery results.</value>
        public AgentReadinessAnalysis AgentReadinessAnalysis { get; private set; } = new AgentReadinessAnalysis();

        /// <summary>Gets the sitemap analysis.</summary>
        /// <value>Sitemap XML validation and sitemap-listed URL probe results.</value>
        public SitemapAnalysis SitemapAnalysis { get; private set; } = new SitemapAnalysis();

        /// <summary>Gets the subdomain discovery analysis.</summary>
        /// <value>CT-backed subdomain discovery with optional DNS verification.</value>
        public SubdomainsAnalysis SubdomainsAnalysis { get; private set; } = new SubdomainsAnalysis();

        /// <summary>Gets the DNS inventory analysis.</summary>
        /// <value>Common record inventory with TTLs and optional authority/additional capture.</value>
        public DnsInventoryAnalysis DnsInventoryAnalysis { get; private set; } = new DnsInventoryAnalysis();

        /// <summary>Gets the DNS trace analysis.</summary>
        /// <value>Iterative authoritative trace log for explainability and debugging.</value>
        public DnsTraceAnalysis DnsTraceAnalysis { get; private set; } = new DnsTraceAnalysis();

        /// <summary>Gets the certificate transparency timeline analysis.</summary>
        /// <value>Issuance/validity timeline and issuer diversity for CT entries.</value>
        public CertificateTransparencyTimelineAnalysis CtTimelineAnalysis { get; private set; } = new CertificateTransparencyTimelineAnalysis();

        /// <summary>Gets the IP enrichment analysis.</summary>
        /// <value>Reverse DNS + ASN/org + geo hints for discovered IPs.</value>
        public IpEnrichmentAnalysis IpEnrichmentAnalysis { get; private set; } = new IpEnrichmentAnalysis();

        /// <summary>Gets the DNS propagation set analysis.</summary>
        /// <value>Multi-resolver DNS visibility summaries (per record type).</value>
        public DnsPropagationSetAnalysis DnsPropagationSet { get; private set; } = new DnsPropagationSetAnalysis();

        /// <summary>Gets the DNS resolver assessment.</summary>
        /// <value>How a set of recursive resolvers answer for the domain, with blocked, failed and missing replies.</value>
        public DnsResolverAssessmentAnalysis DnsResolverAssessment { get; private set; } = new DnsResolverAssessmentAnalysis();

        /// <summary>Gets the HTTPS record analysis.</summary>
        /// <value>The HTTPS records of the website and its Encrypted Client Hello settings, compared with what the servers do.</value>
        public HttpsRecordsAnalysis HttpsRecordsAnalysis { get; private set; } = new HttpsRecordsAnalysis();

        /// <summary>Gets the cached mail domain classification result.</summary>
        /// <value>Best-effort classification of the domain's mail posture.</value>
        public MailDomainClassificationResult? MailDomainClassification { get; private set; }

        // Settings properties moved to DomainHealthCheck.Settings.cs

        /// <summary>
        /// Initializes a new instance of the <see cref="DomainHealthCheck"/> class.
        /// </summary>
        /// <param name="dnsEndpoint">
        /// <para>DNS server to use for queries. Defaults to the system DNS endpoint.</para>
        /// </param>
        /// <param name="internalLogger">
        /// <para>Optional logger for diagnostic output.</para>
        /// </param>
        public DomainHealthCheck(DnsEndpoint dnsEndpoint = DnsEndpoint.System, InternalLogger? internalLogger = null) {

            if (internalLogger != null) {
                _logger = internalLogger;
            }
            _logger.ClearLoggedMessages();
            DnsEndpoint = dnsEndpoint;
            DnsSelectionStrategy = DnsSelectionStrategy.First;

            _publicSuffixList = _bundledPublicSuffixList.Value;

            var preloadPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "hsts_preload.json.gz");
            if (File.Exists(preloadPath)) {
                HttpAnalysis.EnsureHstsPreloadListLoaded(preloadPath);
            }

            DmarcAnalysis.DnsConfiguration = DnsConfiguration;
            WhoisAnalysis.DnsConfiguration = DnsConfiguration;

            SpfAnalysis = new SpfAnalysis() {
                DnsConfiguration = DnsConfiguration
            };

            MXAnalysis = new MXAnalysis() {
                DnsConfiguration = DnsConfiguration
            };

            ReverseDnsAnalysis.DnsConfiguration = DnsConfiguration;
            FcrDnsAnalysis.DnsConfiguration = DnsConfiguration;

            NSAnalysis = new NSAnalysis() {
                DnsConfiguration = DnsConfiguration
            };

            ZoneTransferAnalysis = new ZoneTransferAnalysis();

            DNSBLAnalysis = new DNSBLAnalysis() {
                DnsConfiguration = DnsConfiguration
            };

            MTASTSAnalysis = new MTASTSAnalysis() {
                DnsConfiguration = DnsConfiguration
            };

            DanglingCnameAnalysis.DnsConfiguration = DnsConfiguration;
            SubdomainsAnalysis.DnsConfiguration = DnsConfiguration;
            DnsInventoryAnalysis.DnsConfiguration = DnsConfiguration;
            DnsTraceAnalysis.DnsConfiguration = DnsConfiguration;
            IpEnrichmentAnalysis.DnsConfiguration = DnsConfiguration;

            DnsTtlAnalysis = new DnsTtlAnalysis {
                DnsConfiguration = DnsConfiguration
            };

            // Ensure DKIM analysis can perform auxiliary DNS lookups (CNAME for provider mapping)
            DKIMAnalysis.DnsConfiguration = DnsConfiguration;

            PortAvailabilityAnalysis = new PortAvailabilityAnalysis();
            PortScanAnalysis = new PortScanAnalysis();
            SnmpAnalysis = new SnmpAnalysis();

            IPNeighborAnalysis.DnsConfiguration = DnsConfiguration;
            RpkiAnalysis.DnsConfiguration = DnsConfiguration;
            DnsTunnelingAnalysis = new DnsTunnelingAnalysis();
            TyposquattingAnalysis.DnsConfiguration = DnsConfiguration;
            TyposquattingAnalysis.PublicSuffixList = _publicSuffixList;
            WildcardDnsAnalysis.DnsConfiguration = DnsConfiguration;
            EdnsSupportAnalysis.DnsConfiguration = DnsConfiguration;
            DnsAmplificationAnalysis.DnsConfiguration = DnsConfiguration;
            DnsOverTlsAnalysis.DnsConfiguration = DnsConfiguration;
            FlatteningServiceAnalysis.DnsConfiguration = DnsConfiguration;
            TakeoverCnameAnalysis.DnsConfiguration = DnsConfiguration;
            AutodiscoverAnalysis.DnsConfiguration = DnsConfiguration;

            WebStaticScanAnalysis.DnsConfiguration = DnsConfiguration;

            ApexAddressAnalysis.DnsConfiguration = DnsConfiguration;
            DnsHealthAnalysis.DnsConfiguration = DnsConfiguration;

            _logger.WriteVerbose("DomainHealthCheck initialized.");
            _logger.WriteVerbose("DnsEndpoint: {0}", DnsEndpoint);
            _logger.WriteVerbose("DnsSelectionStrategy: {0}", DnsSelectionStrategy);
        }

        /// <summary>
        /// Downloads the latest public suffix list and refreshes cached data.
        /// Cached data newer than seven days is reused unless <paramref name="force" /> is true.
        /// </summary>
        /// <param name="url">Optional URL to fetch the list from.</param>
        /// <param name="force">Ignore the cache and download fresh data.</param>
        public async Task RefreshPublicSuffixListAsync(string url = DefaultPublicSuffixListUrl, bool force = false) {
            if (string.IsNullOrEmpty(CacheDirectory)) {
                throw new InvalidOperationException("CacheDirectory cannot be null or empty.");
            }

            Directory.CreateDirectory(CacheDirectory);
            var cacheFile = Path.Combine(CacheDirectory, "public_suffix_list.dat");

            if (!force && File.Exists(cacheFile) && DateTime.UtcNow - File.GetLastWriteTimeUtc(cacheFile) < TimeSpan.FromDays(7)) {
                using var file = File.OpenRead(cacheFile);
                _publicSuffixList = PublicSuffixList.Load(file);
                TyposquattingAnalysis.PublicSuffixList = _publicSuffixList;
                return;
            }

            var client = HttpClientFactory.CreateClient();
            using var responseStream = await client.GetStreamAsync(url);
            using var memory = new MemoryStream();
            await responseStream.CopyToAsync(memory);
            var bytes = memory.ToArray();

            using var loadStream = new MemoryStream(bytes, writable: false);
            _publicSuffixList = PublicSuffixList.Load(loadStream);
            File.WriteAllBytes(cacheFile, bytes);

            TyposquattingAnalysis.PublicSuffixList = _publicSuffixList;
        }

        /// <summary>Releases the DNS resolver and certificate copies owned by this health-check instance.</summary>
        public void Dispose() {
            DnsConfiguration.Dispose();
            CertificateAnalysis?.Dispose();
        }

    }}
