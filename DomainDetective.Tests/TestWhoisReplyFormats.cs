using System;
using System.Linq;
using System.Reflection;

namespace DomainDetective.Tests;

/// <summary>Replies in the layouts that registries use today.</summary>
public class TestWhoisReplyFormats {
    [Theory]
    [InlineData("pl", "DOMAIN NAME:            example.pl\nregistrant type:        organization\nnameservers:            ns1.example.pl. [192.0.2.1][2001:db8::1]\n                        ns2.example.pl. [192.0.2.2]\ncreated:                1999.10.27 13:00:00\nlast modified:          2026.10.17 07:01:09\nrenewal date:           2040.10.26 15:00:00\n\noption created:         2026.06.02 23:44:16\noption expiration date: 2041.06.02 23:44:16\n\nREGISTRAR:\nExample Registrar\nStreet 1\nTel: +48.123\nhelp@registrar.example\n", "Example Registrar", 2)]
    [InlineData("nl", "Domain name: example.nl\nStatus:      active\n\nRegistrar:\n   Example Registrar\n   Street 1\n\nAbuse Contact:\n   abuse@registrar.example\n\nDNSSEC:      yes\n\nDomain nameservers:\n   ns1.example.nl          192.0.2.1\n   ns1.example.nl          2001:db8::1\n   dns.example.net\n\nCreation Date: 1999-11-18\n\nUpdated Date: 2026-05-12\n", "Example Registrar", 2)]
    [InlineData("eu", "Domain: example.eu\n\nRegistrant:\n        NOT DISCLOSED!\n\nTechnical:\n        Organisation: Someone Else\n\nRegistrar:\n        Name: Example Registrar\n        Website: https://registrar.example\n\nName servers:\n        ns1.example.eu (192.0.2.1)\n        ns1.example.eu (2001:db8::1)\n        ns2.example.net\n\nKeys:\n        flags:KSK protocol:3\n", "Example Registrar", 2)]
    [InlineData("fi", "domain.............: example.fi\nstatus.............: Registered\ncreated............: 1.1.1991 00:00:00\nexpires............: 26.10.2040 15:00:00\nmodified...........: 18.3.2021 11:36:07\n\nNameservers\n\nnserver............: ns1.example.fi [OK]\nnserver............: ns2.example.fi [OK]\n\nHolder\n\nname...............: Someone\n\nRegistrar\n\nregistrar..........: Example Registrar\n", "Example Registrar", 2)]
    [InlineData("ee", "Domain:\nname:       example.ee\nregistered: 2010-07-04 06:16:54 +03:00\nchanged:    2023-11-15 09:55:06 +02:00\nexpire:     2040-10-26\n\nRegistrant:\nname:       Someone\nchanged:    2020-01-01 00:00:00 +02:00\n\nRegistrar:\nname:       Example Registrar\nphone:      +372 1\n\nName servers:\nnserver:   ns1.example.ee\nnserver:   ns2.example.ee\n", "Example Registrar", 2)]
    [InlineData("cz", "%  (c) registry\n\ndomain:       example.cz\nregistrant:   SOMEONE\nregistrar:    Example Registrar\nregistered:   30.10.1997 01:00:00\nchanged:      17.11.2020 14:25:52\nexpire:       26.10.2040\n\ncontact:      SOMEONE\nname:         Someone\nregistrar:    REG-OTHER\n\nnsset:        SET\nnserver:      ns1.example.cz (192.0.2.1)\nnserver:      ns2.example.cz (192.0.2.2)\n", "Example Registrar", 2)]
    [InlineData("com", "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar\nCreation Date: 1999-01-01T00:00:00Z\nUpdated Date: 2026-01-01T00:00:00Z\nRegistrar Registration Expiration Date: 2040-10-26T15:00:00Z\nName Server: ns1.example.com\nName Server: ns2.example.com\n>>> Last update of WHOIS database: 2026-12-26T00:00:00Z <<<\n", "Example Registrar", 2)]
    public void ReadsTheRegistrationData(string tld, string reply, string registrar, int nameServers) {
        var whois = Parse(tld, reply);

        Assert.Equal("example." + tld, whois.DomainName, ignoreCase: true);
        Assert.Equal(registrar, whois.Registrar);
        Assert.Equal(nameServers, whois.NameServers.Count);
        Assert.All(whois.NameServers, static server => Assert.Equal(UriHostNameType.Dns, Uri.CheckHostName(server)));
        if (tld is not "nl" and not "eu") {
            Assert.StartsWith("2040-10-26", whois.ExpiryDate);
        }
        if (tld is not "eu") {
            Assert.False(string.IsNullOrEmpty(whois.CreationDate));
            Assert.False(string.IsNullOrEmpty(whois.LastUpdated));
        }
        Assert.DoesNotContain(whois.Assessments, static a => a.Severity != AssessmentSeverity.Info);
    }

    [Fact]
    public void TheFirstDateCountsBecauseContactsRepeatTheKey() =>
        Assert.StartsWith("2023-11-15", Parse("ee", "Domain:\nname: example.ee\nchanged: 2023-11-15\n\nRegistrant:\nchanged: 2020-01-01\n").LastUpdated);

    [Fact]
    public void ExpiredRegistrationIsAnError() {
        var whois = Parse("com", "Domain Name: example.com\nRegistry Expiry Date: 2020-01-31T00:00:00Z\n");
        Assert.Contains(whois.Assessments, static a => a.Code == WhoisCodes.Expired && a.Severity == AssessmentSeverity.Error);
    }

    [Theory]
    [InlineData("01/05/2027 23:59:34", "2027-05-01")]
    [InlineData("20270501", "2027-05-01")]
    [InlineData("2027-Aug-22.", "2027-08-22")]
    public void ReadsRegistryDates(string value, string expected) {
        Assert.True(Helpers.RegistryDate.TryParse(value, out var date));
        Assert.Equal(expected, date.ToString("yyyy-MM-dd"));
    }

    [Fact]
    public async System.Threading.Tasks.Task RegistryWithoutAServerIsUnsupported() {
        var whois = new WhoisAnalysis { IanaQueryOverride = _ => System.Threading.Tasks.Task.FromResult("domain: NOSERVER\nwhois:        \nstatus:       ACTIVE\n") };
        await Assert.ThrowsAsync<UnsupportedTldException>(() => whois.QueryWhoisServer("example.noserver"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("<html>Please try again later</html>")]
    public async System.Threading.Tasks.Task NobodyAnsweringIsNotAMissingServer(string? reply) {
        var whois = new WhoisAnalysis { IanaQueryOverride = _ => System.Threading.Tasks.Task.FromResult(reply!) };
        whois.DnsConfiguration.QueryDnsOverride = (_, _) => System.Threading.Tasks.Task.FromResult(Array.Empty<DnsClientX.DnsAnswer>());
        await whois.QueryWhoisServer("example.noanswer");
        Assert.Equal(WhoisCodes.QueryFailed, Assert.Single(whois.Assessments).Code);
    }

    [Fact]
    public async System.Threading.Tasks.Task TheTimeoutCoversTheServerLookup() {
        var whois = new WhoisAnalysis { Timeout = TimeSpan.FromMilliseconds(200), IanaQueryOverride = _ => System.Threading.Tasks.Task.FromResult<string>(null!) };
        whois.DnsConfiguration.QueryDnsResponseOverride = async (_, _, token) => {
            await System.Threading.Tasks.Task.Delay(TimeSpan.FromSeconds(30), token);
            return new DnsClientX.DnsResponse();
        };
        var clock = System.Diagnostics.Stopwatch.StartNew();
        await whois.QueryWhoisServer("example.slowlookup");
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(15));
        Assert.Equal(WhoisCodes.QueryFailed, Assert.Single(whois.Assessments).Code);

        using var cancelled = new System.Threading.CancellationTokenSource(50);
        whois.Timeout = TimeSpan.FromSeconds(20);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => whois.QueryWhoisServer("example.slowlookup", cancelled.Token));
    }

    [Theory]
    [InlineData("example.referring", "Domain Name: example.referring", true)]
    [InlineData("example.otherdomain", "Domain Name: other.otherdomain", false)]
    [InlineData("example.nomatch", "No match", false)]
    [InlineData("example.redacted", "Domain Name: example.redacted", false, "REDACTED")]
    public async System.Threading.Tasks.Task TheRegistrarsExpiryReplacesTheOneFromTheRegistry(string domain, string registrarReply, bool replaces, string registrarExpiry = "2040-10-26T15:00:00Z") {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var address = $"localhost:{((System.Net.IPEndPoint)listener.LocalEndpoint).Port}";
        var soon = DateTime.UtcNow.AddDays(5).ToString("yyyy-MM-ddTHH:mm:ssZ");
        var replies = new[] {
            $"Domain Name: {domain}\nRegistrar: Example Registrar\nRegistry Expiry Date: {soon}\nRegistrar WHOIS Server: {address}\n",
            $"{registrarReply}\nRegistrar: Example Registrar\nRegistrar Registration Expiration Date: {registrarExpiry}\n"
        };
        var server = System.Threading.Tasks.Task.Run(async () => {
            foreach (var reply in replies) {
                using var client = await listener.AcceptTcpClientAsync();
                using var stream = client.GetStream();
                using var reader = new System.IO.StreamReader(stream);
                await reader.ReadLineAsync();
                using var writer = new System.IO.StreamWriter(stream) { AutoFlush = true };
                await writer.WriteAsync(reply);
            }
        });
        try {
            var whois = new WhoisAnalysis { FollowReferral = true, MaxReferralDepth = 1, IanaQueryOverride = _ => System.Threading.Tasks.Task.FromResult($"whois: {address}\n") };
            await whois.QueryWhoisServer(domain);
            Assert.Equal(domain, whois.DomainName);
            Assert.Equal(replaces, whois.ExpiryDate!.StartsWith("2040-10-26", StringComparison.Ordinal));
            Assert.Equal(!replaces, whois.Assessments.Any(static a => a.Code == WhoisCodes.ExpirySoon));
            await server;
        } finally { listener.Stop(); }
    }

    [Theory]
    [InlineData("REDACTED", "2020-01-02T00:00:00Z", "2020-01-02T00:00:00Z")]
    [InlineData("2020-01-02T00:00:00Z", "2021-01-02T00:00:00Z", "2020-01-02T00:00:00Z")]
    [InlineData("REDACTED", "HIDDEN", "REDACTED")]
    public void TheFirstReadableExpiryCounts(string first, string second, string expected) {
        var whois = Parse("com", $"Domain Name: example.com\nRegistrar Registration Expiration Date: {first}\nRegistry Expiry Date: {second}\n");
        Assert.Equal(expected, whois.ExpiryDate);
        Assert.Equal(expected.StartsWith("2020", StringComparison.Ordinal), whois.IsExpired);
    }

    private static WhoisAnalysis Parse(string tld, string reply) {
        var whois = new WhoisAnalysis { WhoisData = reply };
        const BindingFlags flags = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance;
        typeof(WhoisAnalysis).GetProperty("TLD", flags)!.SetValue(whois, tld);
        typeof(WhoisAnalysis).GetMethod("ParseWhoisData", flags)!.Invoke(whois, null);
        return whois;
    }
}
