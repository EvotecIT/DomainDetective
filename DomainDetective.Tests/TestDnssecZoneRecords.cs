using DnsClientX;

namespace DomainDetective.Tests;

public sealed class TestDnssecZoneRecords {
    private const string Zone = "example.com";
    private static readonly string Key = PublishedKey(1);
    private static readonly string OtherKey = PublishedKey(2);
    private readonly Dictionary<(string Name, DnsRecordType Type), string[]> _resolver = new();
    private readonly Dictionary<(string Address, DnsRecordType Type), string[]?> _servers = new();

    public TestDnssecZoneRecords() {
        _resolver[(Zone, DnsRecordType.DNSKEY)] = new[] { Key };
        _resolver[(Zone, DnsRecordType.DS)] = new[] { Ds(Key) };
        _resolver[(Zone, DnsRecordType.NS)] = new[] { "ns1.example.net.", "ns2.example.net." };
        _resolver[("ns1.example.net", DnsRecordType.A)] = new[] { "192.0.2.1" };
        _resolver[("ns2.example.net", DnsRecordType.AAAA)] = new[] { "2001:db8::2" };
        foreach (string address in new[] { "192.0.2.1", "2001:db8::2" }) {
            Serve(address, Key);
        }
    }

    [Fact]
    public void DigestsAndTagsMatchAPublishedZone() {
        var key = DnsSecAnalysis.ZoneKey.Parse("257 3 ECDSAP256SHA256 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==")!;
        var ds = DnsSecAnalysis.DsData.Parse("2371 13 2 B1AE88AFF068DDEC3F7FF662F47D6599C74134425C67106E6C203942D6227EA4")!;
        Assert.Equal(2371, key.Tag);
        Assert.True(ds.Matches("IETF.org.", key));
        Assert.False(ds.Matches("example.com", key));
    }

    [Fact]
    public async Task AHealthyZoneHasNoFindings() {
        _resolver[(Zone, DnsRecordType.CDS)] = new[] { Ds(Key) };
        _resolver[(Zone, DnsRecordType.CDNSKEY)] = new[] { Key };
        _resolver[(Zone, DnsRecordType.NSEC3PARAM)] = new[] { "1 0 0 -" };
        DnsSecAnalysis analysis = await RunAsync();
        Assert.Empty(Findings(analysis));
        Assert.Equal(2, analysis.NameServers.Count);
        Assert.All(analysis.NameServers, server => { Assert.True(server.Answered); Assert.True(server.MatchesDs); Assert.NotNull(server.SignatureExpiration); });
        Assert.Equal(0, analysis.Nsec3Iterations);
    }

    [Fact]
    public async Task EachBrokenNameServerIsFound() {
        Serve("192.0.2.1", Key, expires: DateTimeOffset.UtcNow.AddDays(-2));
        Assert.Equal(new[] { "DNSSEC.NameServer.SignatureExpired" }, Findings(await RunAsync()));

        Serve("192.0.2.1", OtherKey);
        Assert.Equal(new[] { "DNSSEC.NameServer.DsMismatch", "DNSSEC.NameServer.KeysDiffer" }, Findings(await RunAsync()));

        _servers[("192.0.2.1", DnsRecordType.DNSKEY)] = Array.Empty<string>();
        DnsSecAnalysis analysis = await RunAsync();
        Assert.Equal(new[] { "DNSSEC.NameServer.Unsigned" }, Findings(analysis));
        Assert.Contains(analysis.Assessments, item => item.Severity == AssessmentSeverity.Error && item.Message.Contains("ns1.example.net"));

        // a server that does not answer is not a faulty one
        _servers[("192.0.2.1", DnsRecordType.DNSKEY)] = null;
        analysis = await RunAsync();
        Assert.Equal(new[] { "DNSSEC.NameServer.NotChecked" }, Findings(analysis));
        Assert.Null(analysis.NameServers[0].Problem);
    }

    [Fact]
    public async Task AServerWithoutASoaAnswerIsNotCheckedCompletely() {
        _servers[("192.0.2.1", DnsRecordType.SOA)] = null;
        DnsSecAnalysis analysis = await RunAsync();

        Assert.Equal(new[] { "DNSSEC.NameServer.NotChecked" }, Findings(analysis));
        Assert.Equal(new[] { (true, false), (true, true) }, analysis.NameServers.Select(server => (server.Answered, server.Complete)));
        Assert.Contains(DomainDetective.Narratives.DnssecNarrative.Build(analysis).Highlights, line => line.StartsWith("1 of 2 name servers were checked"));
    }

    [Fact]
    public async Task ServersOfAZoneWithoutDsRecordsAreNotErrors() {
        _resolver.Remove((Zone, DnsRecordType.DS));
        _servers[("192.0.2.1", DnsRecordType.DNSKEY)] = Array.Empty<string>();
        Assert.Empty(Findings(await RunAsync()));
    }

    [Fact]
    public async Task CdsRecordsThatWouldBreakTheZoneAreFound() {
        _resolver[(Zone, DnsRecordType.CDS)] = new[] { "0 0 0 00" };
        Assert.Equal(new[] { "DNSSEC.CDS.Delete" }, Findings(await RunAsync()));

        _resolver[(Zone, DnsRecordType.CDS)] = new[] { Ds(OtherKey) };
        Assert.Equal(new[] { "DNSSEC.CDS.Unusable" }, Findings(await RunAsync()));

        _resolver[(Zone, DnsRecordType.CDNSKEY)] = new[] { Key };
        Assert.Contains("DNSSEC.CDS.Inconsistent", Findings(await RunAsync()));

        // a key change in progress: the new key is published, the parent zone still has the old one
        _resolver[(Zone, DnsRecordType.DNSKEY)] = new[] { Key, OtherKey };
        _resolver[(Zone, DnsRecordType.CDNSKEY)] = new[] { OtherKey };
        Assert.Equal(new[] { "DNSSEC.CDS.Pending" }, Findings(await RunAsync()));
    }

    [Fact]
    public async Task NameServersMustAgreeOnCdsRecords() {
        _servers[("192.0.2.1", DnsRecordType.CDS)] = new[] { Ds(Key) };
        Assert.Equal(new[] { "DNSSEC.NameServer.CdsDiffer" }, Findings(await RunAsync()));

        // no answer is not the same as no records
        _servers[("2001:db8::2", DnsRecordType.CDS)] = null;
        Assert.Empty(Findings(await RunAsync()));
    }

    [Fact]
    public async Task CdsRecordsCountWhenTheKeysWereNotAnswered() {
        _servers[("192.0.2.1", DnsRecordType.CDS)] = new[] { Ds(Key) };
        _servers[("2001:db8::2", DnsRecordType.CDS)] = new[] { Ds(Key) };
        _servers[("2001:db8::2", DnsRecordType.DNSKEY)] = null;
        Assert.Equal(new[] { "DNSSEC.NameServer.NotChecked" }, Findings(await RunAsync()));
    }

    [Fact]
    public async Task ABrokenZoneWithoutKeysIsNotMistakenForItsParent() {
        _resolver[("com", DnsRecordType.DNSKEY)] = new[] { OtherKey };
        _resolver.Remove((Zone, DnsRecordType.DNSKEY));
        _servers[("192.0.2.1", DnsRecordType.DNSKEY)] = Array.Empty<string>();
        _servers[("2001:db8::2", DnsRecordType.DNSKEY)] = Array.Empty<string>();
        DnsSecAnalysis analysis = await RunAsync(DnsSecValidationStatus.Bogus);
        Assert.Equal(new[] { "DNSSEC.NameServer.Unsigned" }, Findings(analysis));
        Assert.Equal(2, analysis.NameServers.Count);
    }

    [Fact]
    public async Task MissingNamesOfTheNameServersAreReported() {
        _resolver.Remove((Zone, DnsRecordType.NS));
        Assert.Equal(new[] { "DNSSEC.NameServer.NotChecked" }, Findings(await RunAsync()));
    }

    [Fact]
    public async Task Nsec3IterationsAreReported() {
        _resolver[(Zone, DnsRecordType.NSEC3PARAM)] = new[] { "1 0 100 ABCD" };
        DnsSecAnalysis analysis = await RunAsync();
        Assert.Equal(new[] { "DNSSEC.NSEC3.Iterations" }, Findings(analysis));
        Assert.Equal(100, analysis.Nsec3Iterations);
    }

    [Theory]
    [InlineData(DnsSecValidationStatus.Insecure)]
    [InlineData(DnsSecValidationStatus.Indeterminate)]
    public async Task TheZoneAboveAnUnsignedNameIsNotInspected(DnsSecValidationStatus status) {
        _resolver[(Zone, DnsRecordType.NSEC3PARAM)] = new[] { "1 0 100 -" };
        DnsSecAnalysis analysis = await RunAsync(status);
        Assert.Empty(Findings(analysis));
        Assert.Empty(analysis.NameServers);
    }

    private static string[] Findings(DnsSecAnalysis analysis) => analysis.Assessments.Select(item => item.Code ?? string.Empty)
        .Where(code => code.StartsWith("DNSSEC.NameServer", StringComparison.Ordinal) || code.StartsWith("DNSSEC.CDS", StringComparison.Ordinal) || code.StartsWith("DNSSEC.NSEC3", StringComparison.Ordinal))
        .Distinct().OrderBy(code => code, StringComparer.Ordinal).ToArray();

    private async Task<DnsSecAnalysis> RunAsync(DnsSecValidationStatus status = DnsSecValidationStatus.Secure) {
        var analysis = new DnsSecAnalysis {
            QueryDnsResponseOverride = (name, type, _) => Task.FromResult(Response(name, type, _resolver.TryGetValue((name, type), out string[]? records) ? records : Array.Empty<string>(), status)),
            QueryNameServerOverride = (address, name, type, _) => Task.FromResult(
                !_servers.TryGetValue((address, type), out string[]? records) ? Response(name, type, Array.Empty<string>()) : records == null ? null : Response(name, type, records))
        };
        await analysis.Analyze("www." + Zone, new InternalLogger());
        Assert.Equal(Zone, analysis.ValidatedZone);
        return analysis;
    }

    private void Serve(string address, string key, DateTimeOffset? expires = null) {
        string Signature(string type) => $"{type} 13 2 3600 {(expires ?? DateTimeOffset.UtcNow.AddDays(10)).ToUnixTimeSeconds()} {DateTimeOffset.UtcNow.AddDays(-10).ToUnixTimeSeconds()} {DnsSecAnalysis.ComputeKeyTag(key)} {Zone}. AAAA";
        _servers[(address, DnsRecordType.DNSKEY)] = new[] { key, Signature("DNSKEY") };
        _servers[(address, DnsRecordType.SOA)] = new[] { "ns1.example.net. admin.example.com. 1 2 3 4 5", Signature("SOA") };
    }

    private static DnsResponse Response(string name, DnsRecordType type, string[] records, DnsSecValidationStatus status = DnsSecValidationStatus.NotRequested) {
        var response = new DnsResponse {
            Status = DnsResponseCode.NoError,
            Answers = records.Select(record => new DnsAnswer {
                Name = name,
                Type = record.Contains(" 13 2 3600 ") ? DnsRecordType.RRSIG : type,
                DataRaw = record
            }).ToArray()
        };
        typeof(DnsResponse).GetProperty(nameof(DnsResponse.DnsSecValidationStatus))!.SetValue(response, status);
        return response;
    }

    private static string PublishedKey(byte seed) => $"257 3 ECDSAP256SHA256 {Convert.ToBase64String(Enumerable.Repeat(seed, 64).ToArray())}";

    private static string Ds(string key) {
        var parsed = DnsSecAnalysis.ZoneKey.Parse(key)!;
        return $"{parsed.Tag} ECDSAP256SHA256 2 {parsed.Digest(Zone, 2)}";
    }
}
