using System.Linq;
using System.Reflection;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace DomainDetective.Tests {
    [Collection("DnsblConfiguration")]
    public class TestDnsblReplyCodes {
        [Fact]
        public void HostkarmaMapping() {
            var method = typeof(DNSBLAnalysis).GetMethod("GetReplyCodeMeaning", BindingFlags.NonPublic | BindingFlags.Static)!;
            var result = (ValueTuple<bool, string>)method.Invoke(null, new object[] { "hostkarma.junkemailfilter.com", "127.0.0.2" })!;
            Assert.True(result.Item1);
            Assert.Equal("Blacklisted", result.Item2);
            var result2 = (ValueTuple<bool, string>)method.Invoke(null, new object[] { "hostkarma.junkemailfilter.com", "127.0.0.1" })!;
            Assert.False(result2.Item1);
            Assert.Equal("Whitelisted", result2.Item2);
        }

        [Theory]
        [InlineData("127.0.0.3", false)]
        [InlineData("127.0.0.4", true)]
        [InlineData("127.0.0.5", false)]
        public void HostkarmaListsOnlySourcesOfSpam(string reply, bool listed) {
            // Other tests replace the loaded reply codes, so this reads the shipped list.
            using var stream = typeof(DNSBLAnalysis).Assembly.GetManifestResourceStream("DomainDetective.dnsbl.json")!;
            var shipped = System.Text.Json.JsonSerializer.Deserialize<DnsblConfiguration>(stream, new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
            Assert.Equal(listed, shipped.Providers.Single(static p => p.Domain == "hostkarma.junkemailfilter.com").ReplyCodes![reply].IsListed);
        }

        [Fact]
        public void AddressOutsideTheReplyRangeIsNoListing() => Assert.False(Meaning("dnsbl.example", "203.0.113.7"));

        [Theory]
        [InlineData("multi.uribl.com", "127.0.0.1", false, false)]
        [InlineData("noturibl.com", "127.0.0.1", true, false)]
        [InlineData("dnsbl.example", "203.0.113.7", false, false)]
        [InlineData("custom.example", "203.0.113.7", true, true)]
        public async Task ReadsEachReplyAsTheListMeansIt(string zone, string reply, bool answered, bool listed) {
            var analysis = new DNSBLAnalysis { DnsConfiguration = new DnsConfiguration() };
            var file = System.IO.Path.GetTempFileName();
            try {
                System.IO.File.WriteAllText(file, "{\"providers\":[{\"domain\":\"custom.example\",\"replyCodes\":{\"203.0.113.7\":{\"isListed\":true,\"meaning\":\"Spam\"}}}]}");
                analysis.LoadDnsblConfig(file);
            } finally { System.IO.File.Delete(file); }
            analysis.ClearDNSBL();
            analysis.AddDNSBL(zone);
            analysis.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsClientX.DnsResponse {
                Status = DnsClientX.DnsResponseCode.NoError,
                Answers = type == DnsClientX.DnsRecordType.A ? new[] { new DnsClientX.DnsAnswer { Name = name, Type = type, DataRaw = reply } } : Array.Empty<DnsClientX.DnsAnswer>()
            });
            var records = new List<DNSBLRecord>();
            await foreach (var record in analysis.AnalyzeDNSBLRecords("192.0.2.1", new InternalLogger())) records.Add(record);
            Assert.Equal(answered, records.All(static r => r.QuerySucceeded));
            Assert.Equal(listed, records.Any(static r => r.IsBlackListed));
        }

        private static bool Meaning(string zone, string reply) =>
            ((ValueTuple<bool, string>)typeof(DNSBLAnalysis).GetMethod("GetReplyCodeMeaning", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, new object[] { zone, reply })!).Item1;
    }
}
