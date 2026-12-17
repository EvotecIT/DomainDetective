using DomainDetective.Network;
using DomainDetective.Providers.Endpoint;
using DnsClientX;
using System;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace DomainDetective.Tests;

public class TestEndpointAttribution {
    [Fact]
    public async Task DnsEvidenceResolverRetainsFullCnameChainAndAddresses() {
        var responses = new Dictionary<(string, DnsRecordType), DnsAnswer[]> {
            [("www.example.com", DnsRecordType.CNAME)] = new[] { new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = "edge.example.net." } },
            [("edge.example.net", DnsRecordType.CNAME)] = new[] { new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = "tenant.azurefd.net." } },
            [("tenant.azurefd.net", DnsRecordType.CNAME)] = Array.Empty<DnsAnswer>(),
            [("tenant.azurefd.net", DnsRecordType.A)] = new[] { new DnsAnswer { Type = DnsRecordType.A, DataRaw = "203.0.113.10" } },
            [("tenant.azurefd.net", DnsRecordType.AAAA)] = new[] { new DnsAnswer { Type = DnsRecordType.AAAA, DataRaw = "2001:db8::10" } }
        };
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (name, type, _) => Task.FromResult(responses.TryGetValue((name, type), out DnsAnswer[]? value) ? value : Array.Empty<DnsAnswer>())
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("WWW.Example.COM.");

        Assert.Equal("tenant.azurefd.net", evidence.EffectiveHostName);
        Assert.Equal(new[] { "edge.example.net", "tenant.azurefd.net" }, evidence.CnameChain);
        Assert.Contains("203.0.113.10", evidence.Addresses);
        Assert.Contains("2001:db8::10", evidence.Addresses);
        Assert.False(evidence.LoopDetected);
        Assert.Empty(evidence.Errors);
        Assert.True(evidence.AddressResolutionComplete);
    }

    [Fact]
    public async Task DnsEvidenceResolverTreatsNullOverrideAnswersAsEmpty() {
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (_, _, _) => Task.FromResult<DnsAnswer[]>(null!)
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("empty.example.com");

        Assert.Equal("empty.example.com", evidence.EffectiveHostName);
        Assert.Empty(evidence.CnameChain);
        Assert.Empty(evidence.Addresses);
        Assert.Empty(evidence.Errors);
        Assert.True(evidence.AddressResolutionComplete);
    }

    [Fact]
    public async Task DnsEvidenceResolverSelectsCnameOwnedByCurrentChainNode() {
        DnsAnswer[] shuffledChain = {
            new() { Name = "edge.example.net.", Type = DnsRecordType.CNAME, DataRaw = "tenant.azurefd.net." },
            new() { Name = "www.example.com.", Type = DnsRecordType.CNAME, DataRaw = "edge.example.net." }
        };
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (_, type, _) => Task.FromResult(
                type == DnsRecordType.CNAME ? shuffledChain : Array.Empty<DnsAnswer>())
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("www.example.com");

        Assert.Equal("tenant.azurefd.net", evidence.EffectiveHostName);
        Assert.Equal(new[] { "edge.example.net", "tenant.azurefd.net" }, evidence.CnameChain);
        Assert.False(evidence.LoopDetected);
    }

    [Fact]
    public async Task DnsEvidenceResolverReportsAmbiguousCnameWithoutChoosingByResponseOrder() {
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (_, type, _) => Task.FromResult(type == DnsRecordType.CNAME
                ? new[] {
                    new DnsAnswer { Name = "www.example.com", Type = type, DataRaw = "first.example.net" },
                    new DnsAnswer { Name = "www.example.com", Type = type, DataRaw = "second.example.net" }
                }
                : Array.Empty<DnsAnswer>())
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("www.example.com");

        Assert.Equal("www.example.com", evidence.EffectiveHostName);
        Assert.Empty(evidence.CnameChain);
        Assert.True(evidence.CnameRecordExists);
        Assert.Contains(evidence.Errors, error => error.Contains("multiple distinct targets", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task DnsEvidenceResolverAcceptsTerminalChainAtExactDepthLimit() {
        var resolver = new EndpointDnsEvidenceResolver {
            MaxCnameDepth = 2,
            ResolveAddressesForOriginalHost = false,
            QueryDnsOverride = (name, type, _) => {
                if (type != DnsRecordType.CNAME) {
                    return Task.FromResult(Array.Empty<DnsAnswer>());
                }
                string? next = name switch {
                    "a.example.com" => "b.example.com",
                    "b.example.com" => "c.example.com",
                    _ => null
                };
                return Task.FromResult(next == null
                    ? Array.Empty<DnsAnswer>()
                    : new[] { new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = next } });
            }
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("a.example.com");

        Assert.True(evidence.CnameRecordExists);
        Assert.Equal("c.example.com", evidence.EffectiveHostName);
        Assert.Equal(new[] { "b.example.com", "c.example.com" }, evidence.CnameChain);
        Assert.DoesNotContain(evidence.Errors, error => error.Contains("MaxCnameDepth", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DnsEvidenceResolverReportsDepthOnlyWhenAnotherLinkExists() {
        var resolver = new EndpointDnsEvidenceResolver {
            MaxCnameDepth = 2,
            ResolveAddressesForOriginalHost = false,
            QueryDnsOverride = (name, type, _) => {
                if (type != DnsRecordType.CNAME) {
                    return Task.FromResult(Array.Empty<DnsAnswer>());
                }
                string next = name switch {
                    "a.example.com" => "b.example.com",
                    "b.example.com" => "c.example.com",
                    _ => "d.example.com"
                };
                return Task.FromResult(new[] { new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = next } });
            }
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("a.example.com");

        Assert.Equal("c.example.com", evidence.EffectiveHostName);
        Assert.Equal(new[] { "b.example.com", "c.example.com" }, evidence.CnameChain);
        Assert.Contains(evidence.Errors, error => error.Contains("MaxCnameDepth=2", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("203.0.113.20", "203.0.113.20")]
    [InlineData("2001:db8::20", "2001:db8::20")]
    [InlineData("[2001:db8::21]", "2001:db8::21")]
    [InlineData("::ffff:192.0.2.20", "192.0.2.20")]
    public async Task DnsEvidenceResolverTreatsLiteralAddressAsCompletedEvidence(
        string input,
        string expectedAddress) {
        int queryCount = 0;
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (_, _, _) => {
                queryCount++;
                return Task.FromResult(Array.Empty<DnsAnswer>());
            }
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync(input);

        Assert.Equal(0, queryCount);
        Assert.True(evidence.AddressResolutionComplete);
        Assert.Equal(expectedAddress, Assert.Single(evidence.Addresses));
        Assert.Empty(evidence.CnameChain);
        Assert.Empty(evidence.Errors);
    }

    [Fact]
    public void EndpointParsersRemoveIpv6UriBracketsWithoutChangingUriFormatting() {
        CertificateServiceDescriptor https = CertificateServiceClassifier.Resolve(
            "https://[2001:db8::30]/",
            443);
        var mail = new MailTransportEndpoint("[2001:db8::31]", 25);
        var ftp = new FtpTlsEndpoint("[2001:db8::32]", 990, FtpTlsMode.Implicit);

        Assert.Equal("2001:db8::30", https.Host);
        Assert.Contains("[2001:db8::30]", https.Url);
        Assert.Equal("2001:db8::31", mail.HostName);
        Assert.Equal("2001:db8::32", ftp.HostName);
    }

    [Fact]
    public void EndpointIdentityCanonicalizesBracketedAndUnbracketedIpLiterals() {
        CertificateEndpointIdentity bracketed = CertificateEndpointIdentity.Create(
            "[2001:db8::40]",
            443,
            "HTTPS");
        CertificateEndpointIdentity expanded = CertificateEndpointIdentity.Create(
            "2001:0db8:0000:0000:0000:0000:0000:0040",
            443,
            "HTTPS");
        CertificateEndpointIdentity mapped = CertificateEndpointIdentity.Create(
            "::ffff:192.0.2.40",
            443,
            "HTTPS");

        Assert.Equal(bracketed, expanded);
        Assert.Equal("2001:db8::40", expanded.Host);
        Assert.Equal("192.0.2.40", mapped.Host);
    }

    [Fact]
    public void ProtocolEndpointsRejectBracketsAroundDnsHostnames() {
        var mail = new MailTransportEndpoint("[mail.example.com]", 25);

        ArgumentException mailException = Assert.Throws<ArgumentException>(() => mail.Validate());
        ArgumentException ftpException = Assert.Throws<ArgumentException>(() =>
            new FtpTlsEndpoint("[ftp.example.com]", 21, FtpTlsMode.Explicit));

        Assert.Contains("IPv6", mailException.Message, StringComparison.Ordinal);
        Assert.Contains("IPv6", ftpException.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void HttpsOnArbitraryPortRetainsWebAttributionEligibility() {
        CertificateServiceDescriptor endpoint = CertificateServiceClassifier.Resolve(
            "https://tenant.example.com:10443",
            443);

        EndpointAttributionResult result = new EndpointAttributionDetector().Detect(new EndpointAttributionInput {
            HostName = endpoint.Host,
            Port = endpoint.Port,
            Service = endpoint.Service,
            CnameChain = new[] { "tenant.azurefd.net" }
        });

        Assert.Equal("HTTPS-Alt", endpoint.Service);
        Assert.Equal("azure-front-door", result.Primary?.ServiceId);
    }

    [Fact]
    public async Task DnsEvidenceResolverReportsCnameLoopWithoutDiscardingEvidence() {
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (name, type, _) => {
                if (type != DnsRecordType.CNAME) {
                    return Task.FromResult(Array.Empty<DnsAnswer>());
                }
                string next = name == "a.example.com" ? "b.example.com" : "a.example.com";
                return Task.FromResult(new[] { new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = next } });
            }
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("a.example.com", CancellationToken.None);

        Assert.True(evidence.LoopDetected);
        Assert.Equal(new[] { "b.example.com" }, evidence.CnameChain);
        Assert.Contains(evidence.Errors, error => error.Contains("loop", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task DnsEvidenceResolverTreatsResolverLocalCancellationAsLookupFailure() {
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (_, type, _) => type == DnsRecordType.A
                ? Task.FromException<DnsAnswer[]>(new OperationCanceledException("resolver timeout"))
                : Task.FromResult(Array.Empty<DnsAnswer>())
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("www.example.com", CancellationToken.None);

        Assert.False(evidence.AddressResolutionComplete);
        Assert.Contains(evidence.Errors, error =>
            error.Contains("A lookup", StringComparison.Ordinal) &&
            error.Contains("resolver timeout", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DnsEvidenceResolverTreatsResolverLocalCnameCancellationAsLookupFailure() {
        var resolver = new EndpointDnsEvidenceResolver {
            QueryDnsOverride = (_, type, _) => type == DnsRecordType.CNAME
                ? Task.FromException<DnsAnswer[]>(new OperationCanceledException("resolver CNAME timeout"))
                : Task.FromResult(Array.Empty<DnsAnswer>())
        };

        EndpointDnsEvidence evidence = await resolver.ResolveAsync("www.example.com", CancellationToken.None);

        Assert.Equal("www.example.com", evidence.EffectiveHostName);
        Assert.True(evidence.AddressResolutionComplete);
        Assert.Contains(evidence.Errors, error =>
            error.Contains("CNAME lookup", StringComparison.Ordinal) &&
            error.Contains("resolver CNAME timeout", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DnsEvidenceResolverStillPropagatesCallerCancellation() {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        var resolver = new EndpointDnsEvidenceResolver();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            resolver.ResolveAsync("www.example.com", cancellation.Token));
    }

    [Fact]
    public void EndpointIdentityIncludesServiceAndNormalizesHost() {
        CertificateEndpointIdentity https = CertificateEndpointIdentity.Create(" WWW.Example.COM. ", 443, "HTTPS");
        CertificateEndpointIdentity ldaps = CertificateEndpointIdentity.Create("www.example.com", 443, "LDAPS");

        Assert.Equal("www.example.com|443|HTTPS", https.Key);
        Assert.NotEqual(https, ldaps);
    }

    [Theory]
    [InlineData("100.64.0.1", IpAddressVisibility.Shared)]
    [InlineData("198.18.0.1", IpAddressVisibility.Reserved)]
    [InlineData("192.0.2.1", IpAddressVisibility.Documentation)]
    [InlineData("8.8.8.8", IpAddressVisibility.Public)]
    [InlineData("2001:db8::1", IpAddressVisibility.Documentation)]
    public void IpClassifierHandlesReusableRoutingScopes(string value, IpAddressVisibility expected) {
        Assert.True(IpAddressClassifier.TryClassify(value, out IpAddressVisibility actual));
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData("192.0.2.1", "IPv4")]
    [InlineData("::ffff:192.0.2.1", "IPv4")]
    [InlineData("2001:db8::1", "IPv6")]
    public void IpClassifierReturnsStableAddressFamilyLabels(string value, string expected) {
        Assert.Equal(expected, IpAddressClassifier.GetAddressFamilyLabel(IPAddress.Parse(value)));
    }

    [Fact]
    public void CidrRangeMatchesIpv4AndIpv6AndRejectsWrongFamily() {
        IpCidrRange ipv4 = IpCidrRange.Parse("203.0.113.0/24");
        IpCidrRange ipv6 = IpCidrRange.Parse("2001:db8::/32");

        Assert.True(ipv4.Contains(IPAddress.Parse("203.0.113.42")));
        Assert.False(ipv4.Contains(IPAddress.Parse("203.0.114.1")));
        Assert.True(ipv6.Contains(IPAddress.Parse("2001:db8:1::1")));
        Assert.False(ipv6.Contains(IPAddress.Parse("203.0.113.42")));
    }

    [Fact]
    public void CidrRangeTranslatesIpv4MappedIpv6PrefixWithoutLosingBits() {
        IpCidrRange mapped = IpCidrRange.Parse("::ffff:192.0.2.0/120");
        IpCidrRange broadMapped = IpCidrRange.Parse("::ff00:0:0/80");

        Assert.Equal("192.0.2.0/24", mapped.ToString());
        Assert.True(mapped.Contains(IPAddress.Parse("192.0.2.42")));
        Assert.True(mapped.Contains(IPAddress.Parse("::ffff:192.0.2.42")));
        Assert.False(mapped.Contains(IPAddress.Parse("192.0.3.1")));
        Assert.Equal(80, broadMapped.PrefixLength);
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetworkV6, broadMapped.Network.AddressFamily);
        Assert.True(broadMapped.Contains(IPAddress.Parse("::ffff:192.0.2.42")));
    }

    [Fact]
    public void AzureCatalogParsesOfficialServiceTagShape() {
        const string json = "{\"changeNumber\":\"7\",\"cloud\":\"Public\",\"values\":[{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":{\"changeNumber\":\"3\",\"region\":\"\",\"systemService\":\"AzureFrontDoor\",\"addressPrefixes\":[\"203.0.113.0/24\",\"2001:db8::/32\"]}}]}";

        AzureServiceTagCatalog catalog = AzureServiceTagCatalog.Parse(json, "test-catalog");

        Assert.Equal("7", catalog.ChangeNumber);
        Assert.Equal("Public", catalog.Cloud);
        Assert.Contains("AzureFrontDoor.Frontend", catalog.FindTags(IPAddress.Parse("203.0.113.8")));
        Assert.Contains("AzureFrontDoor.Frontend", catalog.FindTags(IPAddress.Parse("2001:db8::8")));
    }

    [Fact]
    public void AzureCatalogRejectsInvalidAddressPrefixWithTagContext() {
        const string json = "{\"values\":[{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":{\"addressPrefixes\":[\"not-a-cidr\"]}}]}";

        FormatException exception = Assert.Throws<FormatException>(() =>
            AzureServiceTagCatalog.Parse(json, "test-catalog"));

        Assert.Contains("AzureFrontDoor.Frontend", exception.Message, StringComparison.Ordinal);
        Assert.Contains("not-a-cidr", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\"not-an-array\"")]
    [InlineData("{}")]
    public void AzureCatalogRejectsNonArrayAddressPrefixes(string malformedValue) {
        string json = "{\"values\":[{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":{\"addressPrefixes\":" + malformedValue + "}}]}";

        FormatException exception = Assert.Throws<FormatException>(() =>
            AzureServiceTagCatalog.Parse(json, "test-catalog"));

        Assert.Contains("AzureFrontDoor.Frontend", exception.Message, StringComparison.Ordinal);
        Assert.Contains("not an array", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AzureCatalogRejectsNonStringAddressPrefixElements() {
        const string json = "{\"values\":[{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":{\"addressPrefixes\":[123]}}]}";

        FormatException exception = Assert.Throws<FormatException>(() =>
            AzureServiceTagCatalog.Parse(json, "test-catalog"));

        Assert.Contains("AzureFrontDoor.Frontend", exception.Message, StringComparison.Ordinal);
        Assert.Contains("non-string", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AzureCatalogRejectsNamedTagWithoutAddressPrefixes() {
        const string json = "{\"values\":[{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":{\"systemService\":\"AzureFrontDoor\"}}]}";

        FormatException exception = Assert.Throws<FormatException>(() =>
            AzureServiceTagCatalog.Parse(json, "test-catalog"));

        Assert.Contains("AzureFrontDoor.Frontend", exception.Message, StringComparison.Ordinal);
        Assert.Contains("addressPrefixes", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("123")]
    [InlineData("null")]
    [InlineData("{\"unexpected\":true}")]
    public void AzureCatalogRejectsNonStringServiceTagName(string malformedName) {
        string json = "{\"values\":[{\"name\":" + malformedName + ",\"properties\":{\"addressPrefixes\":[]}}]}";

        FormatException exception = Assert.Throws<FormatException>(() =>
            AzureServiceTagCatalog.Parse(json, "test-catalog"));

        Assert.Contains("values[0]", exception.Message, StringComparison.Ordinal);
        Assert.Contains("string name", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("null", "root")]
    [InlineData("{\"values\":[null]}", "values[0]")]
    [InlineData("{\"values\":[123]}", "values[0]")]
    [InlineData("{\"values\":[\"not-an-object\"]}", "values[0]")]
    [InlineData("{\"values\":[{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":null}]}", "properties object")]
    public void AzureCatalogRejectsNonObjectStructuralElements(string json, string expectedContext) {
        FormatException exception = Assert.Throws<FormatException>(() =>
            AzureServiceTagCatalog.Parse(json, "test-catalog"));

        Assert.Contains(expectedContext, exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("edge.azurefd.net", "azure-front-door")]
    [InlineData("edge.azureedge.net", "azure-cdn")]
    [InlineData("edge.trafficmanager.net", "azure-traffic-manager")]
    [InlineData("cdn.perf1.com", "redirection")]
    public void CnameSignalsProduceDistinctPrimaryServices(string cname, string expectedService) {
        var detector = new EndpointAttributionDetector();

        EndpointAttributionResult result = detector.Detect(new EndpointAttributionInput {
            HostName = "service.example.com",
            Port = 443,
            Service = "HTTPS",
            CnameChain = new[] { cname }
        });

        Assert.NotNull(result.Primary);
        Assert.Equal(expectedService, result.Primary!.ServiceId);
        Assert.Contains(result.Primary.Evidence, evidence => evidence.Kind == EndpointAttributionSignalKind.Cname);
    }

    [Fact]
    public void IssuerOnlyIsReviewCandidateNotPrimaryAttribution() {
        var detector = new EndpointAttributionDetector();

        EndpointAttributionResult result = detector.Detect(new EndpointAttributionInput {
            HostName = "unrelated.example.com",
            Port = 443,
            Service = "HTTPS",
            CertificateIssuer = "CN=DigiCert Global G2"
        });

        Assert.Null(result.Primary);
        Assert.NotEmpty(result.Candidates);
        Assert.All(result.Candidates, candidate => Assert.False(candidate.EligibleAsPrimary));
    }

    [Fact]
    public void CurrentAzureServiceTagCanEstablishFrontDoorAttribution() {
        const string json = "{\"changeNumber\":\"12\",\"cloud\":\"Public\",\"values\":[{\"name\":\"AzureFrontDoor.Frontend\",\"properties\":{\"addressPrefixes\":[\"203.0.113.0/24\"]}}]}";
        AzureServiceTagCatalog tags = AzureServiceTagCatalog.Parse(json, "downloaded-service-tags.json");
        var detector = new EndpointAttributionDetector();

        EndpointAttributionResult result = detector.Detect(new EndpointAttributionInput {
            HostName = "service.example.com",
            Port = 443,
            Service = "HTTPS",
            IpAddresses = new[] { "203.0.113.20" },
            AzureServiceTags = tags
        });

        Assert.Equal("azure-front-door", result.Primary?.ServiceId);
        Assert.Contains(result.Primary!.Evidence, evidence =>
            evidence.Kind == EndpointAttributionSignalKind.AzureServiceTag &&
            evidence.Source == "downloaded-service-tags.json");
        Assert.Equal("downloaded-service-tags.json", result.AzureServiceTagSource);
        Assert.Equal("12", result.AzureServiceTagChangeNumber);
        Assert.Equal("Public", result.AzureServiceTagCloud);
        Assert.NotNull(result.AzureServiceTagRetrievedAtUtc);
    }

    [Fact]
    public void PointInTimeIpSeedWithGenericIssuerRemainsReviewOnly() {
        var detector = new EndpointAttributionDetector();

        EndpointAttributionResult result = detector.Detect(new EndpointAttributionInput {
            HostName = "service.example.com",
            Port = 443,
            Service = "HTTPS",
            IpAddresses = new[] { "81.92.94.54" },
            CertificateIssuer = "CN=DigiCert TLS RSA SHA256 2020 CA1"
        });

        Assert.Null(result.Primary);
        EndpointAttributionCandidate candidate = Assert.Single(result.Candidates, item => item.RuleId == "builtin.nameshield.redirection");
        Assert.False(candidate.EligibleAsPrimary);
        Assert.Contains(candidate.Evidence, evidence => evidence.Kind == EndpointAttributionSignalKind.IpAddress);
        Assert.Contains(candidate.Evidence, evidence => evidence.Kind == EndpointAttributionSignalKind.CertificateIssuer);
    }

    [Fact]
    public void PointInTimeIpSeedAloneRemainsReviewCandidate() {
        EndpointAttributionResult result = new EndpointAttributionDetector().Detect(new EndpointAttributionInput {
            HostName = "service.example.com",
            Port = 443,
            Service = "HTTPS",
            IpAddresses = new[] { "81.92.94.54" }
        });

        Assert.Null(result.Primary);
        EndpointAttributionCandidate candidate = Assert.Single(result.Candidates, item => item.RuleId == "builtin.nameshield.redirection");
        Assert.False(candidate.EligibleAsPrimary);
    }

    [Theory]
    [InlineData("FTPS-EXPLICIT")]
    [InlineData("SMTP-STARTTLS")]
    public void HttpManagedServiceRulesDoNotClassifyOtherProtocols(string service) {
        EndpointAttributionResult result = new EndpointAttributionDetector().Detect(new EndpointAttributionInput {
            HostName = "service.example.com",
            Port = service == "FTPS-EXPLICIT" ? 21 : 25,
            Service = service,
            CnameChain = new[] { "tenant.azurefd.net", "cdn.perf1.com" },
            IpAddresses = new[] { "81.92.94.54" },
            CertificateIssuer = "DigiCert"
        });

        Assert.DoesNotContain(result.Candidates, candidate =>
            candidate.RuleId == "builtin.microsoft.azure-front-door" ||
            candidate.RuleId == "builtin.nameshield.redirection");
    }

    [Fact]
    public void CustomRuleReplacesBuiltInRuleByStableIdentifier() {
        EndpointAttributionCatalog catalog = EndpointAttributionCatalog.CreateDefault();
        var custom = new EndpointAttributionRule {
            RuleId = "custom.edge",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Example Edge"
        };
        custom.CnameSuffixes.Add("edge.example.net");
        catalog.AddOrReplace(custom);

        EndpointAttributionResult result = new EndpointAttributionDetector(catalog).Detect(new EndpointAttributionInput {
            HostName = "www.example.com",
            CnameChain = new[] { "tenant.edge.example.net" }
        });

        Assert.Equal("example", result.Primary?.ProviderId);
        Assert.Equal("custom.edge", result.Primary?.RuleId);
        Assert.Single(result.Candidates, candidate => candidate.RuleId == "custom.edge");
    }

    [Fact]
    public void CustomRuleReplacementNormalizesStableIdentifier() {
        var catalog = new EndpointAttributionCatalog();
        var original = new EndpointAttributionRule {
            RuleId = "custom.edge",
            RuleVersion = "1",
            ProviderId = "first",
            ServiceId = "edge",
            DisplayName = "First Edge"
        };
        original.CnameSuffixes.Add("old-edge.example.net");
        catalog.AddOrReplace(original);
        var replacement = new EndpointAttributionRule {
            RuleId = " custom.edge ",
            RuleVersion = "2",
            ProviderId = "replacement",
            ServiceId = "edge",
            DisplayName = "Replacement Edge"
        };
        replacement.CnameSuffixes.Add("edge.example.net");

        catalog.AddOrReplace(replacement);

        EndpointAttributionRule stored = Assert.Single(catalog.Rules);
        Assert.Equal("custom.edge", stored.RuleId);
        Assert.Equal("replacement", stored.ProviderId);
        _ = new EndpointAttributionDetector(catalog);
    }

    [Fact]
    public void OfflineCatalogAgeUsesOriginalSnapshotTimeAcrossReloads() {
        string path = System.IO.Path.GetTempFileName();
        try {
            var retrieved = new DateTimeOffset(2026, 8, 1, 0, 0, 0, TimeSpan.Zero);
            System.IO.File.WriteAllText(path, "{\"values\":[{\"name\":\"sample\",\"properties\":{\"addressPrefixes\":[\"192.0.2.0/24\"]}}]}");
            System.IO.File.SetLastWriteTimeUtc(path, retrieved.UtcDateTime);
            var first = AzureServiceTagCatalog.LoadSnapshot(path);
            Assert.Equal(retrieved, first.RetrievedAtUtc);
            Assert.True(first.IsCurrent(retrieved.AddDays(7), TimeSpan.FromDays(7)));
            var second = AzureServiceTagCatalog.LoadSnapshot(path);
            Assert.False(second.IsCurrent(retrieved.AddDays(7).AddSeconds(1), TimeSpan.FromDays(7)));
            Assert.False(second.IsCurrent(retrieved.AddMinutes(-1), TimeSpan.FromDays(7)));
        } finally {
            System.IO.File.Delete(path);
        }
    }

    [Fact]
    public void ProviderRolesSeparateDeliveryFromDnsAndRetainCompetingDeliveryClaims() {
        var catalog = new EndpointAttributionCatalog();
        foreach (var role in new[] { "delivery", "dns" }) {
            var rule = new EndpointAttributionRule {
                RuleId = "example." + role, RuleVersion = "1", ProviderId = role + "-company",
                ServiceId = role, DisplayName = role, ProviderRole = role
            };
            rule.CnameSuffixes.Add("edge.example.test");
            catalog.AddOrReplace(rule);
        }

        var input = new EndpointAttributionInput { HostName = "portal.example.test", CnameChain = new[] { "a.edge.example.test" } };
        var first = new EndpointAttributionDetector(catalog).Detect(input);
        Assert.True(first.IsAmbiguous);
        Assert.Equal("dns-company", first.ByRole["dns"].Primary?.ProviderId);
        Assert.Equal("delivery-company", first.ByRole["delivery"].Primary?.ProviderId);
        var competing = new EndpointAttributionRule {
            RuleId = "example.second", RuleVersion = "1", ProviderId = "second",
            ServiceId = "edge", DisplayName = "Second", ProviderRole = "Delivery"
        };
        competing.CnameSuffixes.Add("edge.example.test");
        catalog.AddOrReplace(competing);
        var result = new EndpointAttributionDetector(catalog).Detect(input);
        Assert.True(result.ByRole["delivery"].HasCompetingEvidence);
        Assert.True(result.ByRole["delivery"].IsAmbiguous);
        Assert.Null(result.ByRole["delivery"].Primary);
        Assert.Equal(2, result.ByRole["delivery"].Candidates.Count);
        Assert.Equal("dns-company", result.ByRole["dns"].Primary?.ProviderId);
    }

    [Fact]
    public void DetectorNormalizesProviderAndServiceIdentityBeforeAmbiguityComparison() {
        var catalog = new EndpointAttributionCatalog();
        foreach ((string ruleId, string providerId, string serviceId) in new[] {
            ("custom.edge-a", "example", "edge"),
            ("custom.edge-b", " example ", " edge ")
        }) {
            var rule = new EndpointAttributionRule {
                RuleId = ruleId,
                RuleVersion = "1",
                ProviderId = providerId,
                ServiceId = serviceId,
                DisplayName = "Example Edge"
            };
            rule.CnameSuffixes.Add("edge.example.net");
            catalog.Rules.Add(rule);
        }

        EndpointAttributionResult result = new EndpointAttributionDetector(catalog).Detect(new EndpointAttributionInput {
            HostName = "www.example.com",
            CnameChain = new[] { "tenant.edge.example.net" }
        });

        Assert.False(result.IsAmbiguous);
        Assert.NotNull(result.Primary);
        Assert.All(result.Candidates, candidate => {
            Assert.Equal("example", candidate.ProviderId);
            Assert.Equal("edge", candidate.ServiceId);
        });
    }

    [Fact]
    public void CustomRuleRejectsMalformedIpPrefixWithRuleContext() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.invalid-prefix",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Example Edge"
        };
        rule.IpAddressPrefixes.Add("not-a-cidr");

        FormatException exception = Assert.Throws<FormatException>(() => catalog.AddOrReplace(rule));

        Assert.Contains("custom.invalid-prefix", exception.Message, StringComparison.Ordinal);
        Assert.Contains("not-a-cidr", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("", "edge", "ProviderId")]
    [InlineData("example", "", "ServiceId")]
    public void CustomRuleRequiresStableProviderAndServiceIdentity(
        string providerId,
        string serviceId,
        string expectedField) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.missing-identity",
            RuleVersion = "1",
            ProviderId = providerId,
            ServiceId = serviceId,
            DisplayName = "Incomplete Rule"
        };

        ArgumentException exception = Assert.Throws<ArgumentException>(() => catalog.AddOrReplace(rule));

        Assert.Contains("custom.missing-identity", exception.Message, StringComparison.Ordinal);
        Assert.Contains(expectedField, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CustomRuleRejectsIpAddressAsItsOwnCorroboratingSignal() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.self-corroborating-ip",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Invalid IP Rule",
            RequireCorroborationForIpAddressPrimary = true
        };
        rule.IpAddressPrefixes.Add("203.0.113.0/24");
        rule.IpAddressPrimaryCorroboratingSignals.Add(EndpointAttributionSignalKind.IpAddress);

        ArgumentException exception = Assert.Throws<ArgumentException>(() => catalog.AddOrReplace(rule));

        Assert.Contains("custom.self-corroborating-ip", exception.Message, StringComparison.Ordinal);
        Assert.Contains("own corroborating signal", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CustomRuleRejectsUndefinedCorroboratingSignalKind() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.undefined-signal",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Invalid Signal Rule"
        };
        rule.IpAddressPrimaryCorroboratingSignals.Add((EndpointAttributionSignalKind)999);

        ArgumentOutOfRangeException exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            catalog.AddOrReplace(rule));

        Assert.Equal((EndpointAttributionSignalKind)999, exception.ActualValue);
        Assert.Contains("custom.undefined-signal", exception.Message, StringComparison.Ordinal);
        Assert.Contains("undefined corroborating signal", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CustomRuleRequiresUsableEvidenceMatcher(bool addWhitespaceMatchers) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.no-evidence",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "No Evidence Rule"
        };
        if (addWhitespaceMatchers) {
            rule.HostnamePrefixes.Add(" ");
            rule.CnameSuffixes.Add("\t");
            rule.IpAddressPrefixes.Add(" ");
            rule.AzureServiceTagNames.Add("\r\n");
            rule.CertificateIssuerContains.Add(" ");
            rule.RedirectTargetSuffixes.Add("\t");
            rule.ReverseDnsSuffixes.Add(" ");
            rule.AutonomousSystemNumbers.Add("\r\n");
        }

        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            catalog.AddOrReplace(rule));

        Assert.Contains("custom.no-evidence", exception.Message, StringComparison.Ordinal);
        Assert.Contains("usable evidence matcher", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(nameof(EndpointAttributionRule.CnameSuffixes))]
    [InlineData(nameof(EndpointAttributionRule.RedirectTargetSuffixes))]
    [InlineData(nameof(EndpointAttributionRule.ReverseDnsSuffixes))]
    public void CustomRuleRejectsHostSuffixThatNormalizesToEmpty(string matcherProperty) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.empty-normalized-suffix",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Empty Normalized Suffix Rule"
        };
        ((List<string>)typeof(EndpointAttributionRule).GetProperty(matcherProperty)!.GetValue(rule)!).Add(" . ");

        ArgumentException exception = Assert.Throws<ArgumentException>(() => catalog.AddOrReplace(rule));

        Assert.Empty((List<string>)typeof(EndpointAttributionRule).GetProperty(matcherProperty)!.GetValue(rule)!);
        Assert.Contains("custom.empty-normalized-suffix", exception.Message, StringComparison.Ordinal);
        Assert.Contains("usable evidence matcher", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CustomRuleNormalizesAndDeduplicatesHostSuffixMatchers() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.normalized-suffixes",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Normalized Suffix Rule"
        };
        rule.CnameSuffixes.Add(" Edge.Example.NET. ");
        rule.CnameSuffixes.Add("edge.example.net");

        catalog.AddOrReplace(rule);

        Assert.Equal(new[] { "edge.example.net" }, rule.CnameSuffixes);
    }

    [Fact]
    public void DetectorRejectsRuleWithoutUsableEvidenceAddedThroughMutableCatalog() {
        var catalog = new EndpointAttributionCatalog();
        catalog.Rules.Add(new EndpointAttributionRule {
            RuleId = "custom.mutable-no-evidence",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "No Evidence Rule"
        });

        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            new EndpointAttributionDetector(catalog));

        Assert.Contains("custom.mutable-no-evidence", exception.Message, StringComparison.Ordinal);
        Assert.Contains("usable evidence matcher", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(65536)]
    [InlineData(70000)]
    public void CustomRuleRejectsInvalidApplicablePort(int invalidPort) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.invalid-port",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Invalid Port Rule"
        };
        rule.ApplicablePorts.Add(invalidPort);

        ArgumentOutOfRangeException exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            catalog.AddOrReplace(rule));

        Assert.Equal(invalidPort, exception.ActualValue);
        Assert.Contains("custom.invalid-port", exception.Message, StringComparison.Ordinal);
        Assert.Contains("between 1 and 65535", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void CustomRuleRejectsEmptyApplicableService(string? invalidService) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.invalid-service",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Invalid Service Rule"
        };
        rule.HostnamePrefixes.Add("edge.");
        rule.ApplicableServices.Add(invalidService!);

        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            catalog.AddOrReplace(rule));

        Assert.Contains("custom.invalid-service", exception.Message, StringComparison.Ordinal);
        Assert.Contains("empty applicable service", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CustomRuleNormalizesAndDeduplicatesApplicableServices() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.normalized-service",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Normalized Service Rule"
        };
        rule.HostnamePrefixes.Add("edge.");
        rule.ApplicableServices.Add(" HTTPS ");
        rule.ApplicableServices.Add("https");

        catalog.AddOrReplace(rule);

        Assert.Equal(new[] { "HTTPS" }, rule.ApplicableServices);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void CustomRuleRejectsEmptyRuleVersion(string? invalidVersion) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.invalid-version",
            RuleVersion = invalidVersion!,
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Invalid Version Rule"
        };
        rule.HostnamePrefixes.Add("edge.");

        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            catalog.AddOrReplace(rule));

        Assert.Contains("custom.invalid-version", exception.Message, StringComparison.Ordinal);
        Assert.Contains("RuleVersion", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CustomRuleNormalizesRuleVersion() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.normalized-version",
            RuleVersion = " 2026.09 ",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Normalized Version Rule"
        };
        rule.HostnamePrefixes.Add("edge.");

        catalog.AddOrReplace(rule);

        Assert.Equal("2026.09", rule.RuleVersion);
    }

    [Fact]
    public void DetectorRejectsMissingRuleVersionAddedThroughMutableCatalog() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.mutable-missing-version",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Missing Version Rule"
        };
        rule.HostnamePrefixes.Add("edge.");
        catalog.Rules.Add(rule);

        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            new EndpointAttributionDetector(catalog));

        Assert.Contains("custom.mutable-missing-version", exception.Message, StringComparison.Ordinal);
        Assert.Contains("RuleVersion", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(-0.01d)]
    [InlineData(1.01d)]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    public void CustomRuleRejectsInvalidMinimumScore(double invalidScore) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.invalid-score",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Invalid Score Rule",
            MinimumScore = invalidScore
        };

        ArgumentOutOfRangeException exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            catalog.AddOrReplace(rule));

        Assert.Contains("custom.invalid-score", exception.Message, StringComparison.Ordinal);
        Assert.Contains("between 0 and 1", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void DetectorRejectsDuplicateRuleIdentifiersInMutableCatalog() {
        var catalog = new EndpointAttributionCatalog();
        foreach (string providerId in new[] { "provider-a", "provider-b" }) {
            var rule = new EndpointAttributionRule {
                RuleId = "custom.duplicate",
                RuleVersion = "1",
                ProviderId = providerId,
                ServiceId = "edge",
                DisplayName = "Duplicate Rule"
            };
            rule.HostnamePrefixes.Add("edge.");
            catalog.Rules.Add(rule);
        }

        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            new EndpointAttributionDetector(catalog));

        Assert.Contains("custom.duplicate", exception.Message, StringComparison.Ordinal);
        Assert.Contains("duplicate", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(true, EndpointAttributionSignalKind.ReverseDns)]
    [InlineData(false, EndpointAttributionSignalKind.AutonomousSystem)]
    public void DetectorUsesExplicitReverseDnsAndAutonomousSystemEvidence(
        bool useReverseDns,
        EndpointAttributionSignalKind expectedSignal) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.explicit-network-evidence",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Example Edge"
        };
        if (useReverseDns) {
            rule.ReverseDnsSuffixes.Add("edge.example.net");
        } else {
            rule.AutonomousSystemNumbers.Add("64500");
        }
        catalog.AddOrReplace(rule);

        EndpointAttributionResult result = new EndpointAttributionDetector(catalog).Detect(
            new EndpointAttributionInput {
                HostName = "service.example.com",
                ReverseDnsNames = new[] { "node.edge.example.net" },
                AutonomousSystemNumbers = new[] { "64500" }
            });

        Assert.Equal("custom.explicit-network-evidence", result.Primary?.RuleId);
        Assert.Contains(result.Primary!.Evidence, evidence => evidence.Kind == expectedSignal);
    }

    [Theory]
    [InlineData("64500", "AS64500")]
    [InlineData("AS64500", "64500")]
    [InlineData("as064500", "AS64500")]
    public void DetectorNormalizesAutonomousSystemPrefixes(string ruleValue, string observedValue) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.normalized-asn",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Example Edge"
        };
        rule.AutonomousSystemNumbers.Add(ruleValue);
        catalog.AddOrReplace(rule);

        EndpointAttributionResult result = new EndpointAttributionDetector(catalog).Detect(
            new EndpointAttributionInput {
                HostName = "service.example.com",
                AutonomousSystemNumbers = new[] { observedValue }
            });

        Assert.Equal(new[] { "64500" }, rule.AutonomousSystemNumbers);
        Assert.Equal("custom.normalized-asn", result.Primary?.RuleId);
        EndpointAttributionEvidence evidence = Assert.Single(result.Primary!.Evidence);
        Assert.Equal("64500", evidence.ObservedValue);
        Assert.Equal("64500", evidence.MatchedValue);
    }

    [Theory]
    [InlineData("AS")]
    [InlineData("AS0")]
    [InlineData("AS4294967296")]
    [InlineData("not-an-asn")]
    public void CustomRuleRejectsInvalidAutonomousSystemNumber(string invalidValue) {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.invalid-asn",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Invalid ASN Rule"
        };
        rule.AutonomousSystemNumbers.Add(invalidValue);

        ArgumentException exception = Assert.Throws<ArgumentException>(() =>
            catalog.AddOrReplace(rule));

        Assert.Contains("custom.invalid-asn", exception.Message, StringComparison.Ordinal);
        Assert.Contains("autonomous system number", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DetectorRejectsMalformedPrefixAddedThroughMutableRuleCollection() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.mutable-invalid-prefix",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Example Edge"
        };
        rule.IpAddressPrefixes.Add("203.0.113.0/99");
        catalog.Rules.Add(rule);

        FormatException exception = Assert.Throws<FormatException>(() =>
            new EndpointAttributionDetector(catalog));

        Assert.Contains("custom.mutable-invalid-prefix", exception.Message, StringComparison.Ordinal);
        Assert.Contains("203.0.113.0/99", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void DetectorSnapshotsAndCompilesCustomPrefixesAtConstruction() {
        var catalog = new EndpointAttributionCatalog();
        var rule = new EndpointAttributionRule {
            RuleId = "custom.compiled-prefix",
            RuleVersion = "1",
            ProviderId = "example",
            ServiceId = "edge",
            DisplayName = "Example Edge"
        };
        rule.IpAddressPrefixes.Add("203.0.113.0/24");
        catalog.AddOrReplace(rule);
        var detector = new EndpointAttributionDetector(catalog);

        rule.IpAddressPrefixes.Clear();
        rule.IpAddressPrefixes.Add("invalid-after-construction");
        EndpointAttributionResult result = detector.Detect(new EndpointAttributionInput {
            HostName = "www.example.com",
            IpAddresses = new[] { "203.0.113.10" }
        });

        Assert.Equal("example", result.Primary?.ProviderId);
        Assert.Equal("edge", result.Primary?.ServiceId);
    }

    [Fact]
    public void EqualEligibleCandidatesRemainExplicitlyAmbiguous() {
        var catalog = new EndpointAttributionCatalog();
        foreach (string provider in new[] { "provider-a", "provider-b" }) {
            var rule = new EndpointAttributionRule {
                RuleId = provider + ".edge",
                RuleVersion = "1",
                ProviderId = provider,
                ServiceId = "edge",
                DisplayName = provider
            };
            rule.CnameSuffixes.Add("shared.edge.example");
            catalog.Rules.Add(rule);
        }

        EndpointAttributionResult result = new EndpointAttributionDetector(catalog).Detect(new EndpointAttributionInput {
            HostName = "www.example.com",
            Port = 443,
            Service = "HTTPS",
            CnameChain = new[] { "tenant.shared.edge.example" }
        });

        Assert.True(result.IsAmbiguous);
        Assert.Null(result.Primary);
        Assert.Equal(2, result.Candidates.Count(candidate => candidate.EligibleAsPrimary));
    }

    [Fact]
    public void EqualRulesThatAgreeOnIdentityAreNotAmbiguous() {
        var catalog = new EndpointAttributionCatalog();
        foreach (string ruleId in new[] { "shared.edge.a", "shared.edge.b" }) {
            var rule = new EndpointAttributionRule {
                RuleId = ruleId,
                RuleVersion = "1",
                ProviderId = "shared-provider",
                ServiceId = "edge",
                DisplayName = "Shared Edge"
            };
            rule.CnameSuffixes.Add("shared.edge.example");
            catalog.Rules.Add(rule);
        }

        EndpointAttributionResult result = new EndpointAttributionDetector(catalog).Detect(new EndpointAttributionInput {
            HostName = "www.example.com",
            Port = 443,
            Service = "HTTPS",
            CnameChain = new[] { "tenant.shared.edge.example" }
        });

        Assert.False(result.IsAmbiguous);
        Assert.Equal("shared-provider", result.Primary?.ProviderId);
        Assert.Equal(2, result.Candidates.Count(candidate => candidate.EligibleAsPrimary));
    }
}
