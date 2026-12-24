using System.Text.Json;
using DnsClientX;
using Xunit.Abstractions;

namespace DomainDetective.CLI.Tests;

[Collection("HttpListener")]
public class TestBatchOutputEvidence {
    private readonly ITestOutputHelper _output;
    public TestBatchOutputEvidence(ITestOutputHelper output) => _output = output;

    [Theory]
    [InlineData("json")]
    [InlineData("summary")]
    [InlineData("report")]
    [InlineData("details")]
    public async Task FailedDomainDoesNotDiscardPartialOrLaterResults(string format) {
        using var partial = CreateHealth(true);
        using var complete = CreateHealth(false);
        var checks = new[] { HealthCheckType.CAA, HealthCheckType.SOA };
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => partial.Verify("partial.example", checks,
            executionOptions: new HealthCheckExecutionOptions { EnableParallelism = false }));
        var originalFrame = error.StackTrace!.Split(Environment.NewLine)[0];
        await complete.Verify("complete.example", checks);
        var runs = new[] {
            new DomainHealthCheckRun("partial.example", partial, error),
            new DomainHealthCheckRun("factory.example", null, new InvalidOperationException("Synthetic factory failure")),
            new DomainHealthCheckRun("complete.example", complete, null)
        };
        using var output = new ConsoleCapture(200);
        if (format == "json") {
            Assert.Equal(1, CommandUtilities.WriteBatchResults(runs, checks, false, false, false, false, true, false, false));
        } else {
            var thrown = Assert.Throws<InvalidOperationException>(() => CommandUtilities.WriteBatchResults(runs, checks,
                false, false, false, false, false, format == "summary", false, format == "details"));
            Assert.Same(error, thrown);
            Assert.Contains(originalFrame, thrown.StackTrace);
        }
        string text = format == "json" ? output.Results : output.Results + output.Messages;
        _output.WriteLine(text);
        Assert.Contains("partial.example", text);
        Assert.Contains("factory.example", text);
        Assert.Contains("complete.example", text);
        if (format == "json") {
            var documents = ParseJsonValues(text);
            try {
                Assert.Equal(3, documents.Count);
                Assert.False(documents[0].RootElement.GetProperty("VerificationCompleted").GetBoolean());
                Assert.False(documents[1].RootElement.GetProperty("VerificationCompleted").GetBoolean());
                Assert.True(documents[2].RootElement.GetProperty("VerificationCompleted").GetBoolean());
                Assert.Equal("partial.example", documents[0].RootElement.GetProperty("DomainName").GetString());
                Assert.Equal("factory.example", documents[1].RootElement.GetProperty("DomainName").GetString());
                Assert.Equal("complete.example", documents[2].RootElement.GetProperty("DomainName").GetString());
            } finally { foreach (var document in documents) { document.Dispose(); } }
        } else {
            Assert.Contains("incomplete", text, StringComparison.OrdinalIgnoreCase);
            if (format == "details") {
                Assert.Contains("CAA for partial.example", text);
                Assert.DoesNotContain("SOA for partial.example -", text);
                Assert.Contains("SOA for complete.example", text);
            }
        }
    }

    [Fact]
    public async Task RejectedInputsReturnIdentifiedJsonAndFailureWithoutHumanOutput() {
        using var output = new ConsoleCapture();
        {
            int result = await CommandUtilities.RunChecks(new[] { "bad[one]", "bad[two]" }, new[] { HealthCheckType.CAA },
                false, false, false, false, true, false, false, false, null, true, false, null);
            Assert.Equal(1, result);
            var documents = ParseJsonValues(output.Results);
            try {
                Assert.Equal(2, documents.Count);
                for (int index = 0; index < documents.Count; index++) {
                    var root = documents[index].RootElement;
                    Assert.Equal(index == 0 ? "bad[one]" : "bad[two]", root.GetProperty("DomainName").GetString());
                    Assert.False(root.GetProperty("VerificationCompleted").GetBoolean());
                    Assert.Contains("Invalid host name", root.GetProperty("VerificationError").GetString());
                }
            } finally { foreach (var document in documents) { document.Dispose(); } }
        }
    }


    private static DomainHealthCheck CreateHealth(bool fail) {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, type, _) => {
            if (fail && type == DnsRecordType.SOA) { FailSoa(); }
            return Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError });
        };
        return health;
    }

    private static void FailSoa() => throw new InvalidOperationException("Synthetic SOA failure");

    private static List<JsonDocument> ParseJsonValues(string text) {
        var bytes = System.Text.Encoding.UTF8.GetBytes(text);
        var documents = new List<JsonDocument>();
        int offset = 0;
        while (offset < bytes.Length) {
            if (char.IsWhiteSpace((char)bytes[offset])) { offset++; continue; }
            var reader = new Utf8JsonReader(bytes.AsSpan(offset));
            documents.Add(JsonDocument.ParseValue(ref reader));
            offset += (int)reader.BytesConsumed;
        }
        return documents;
    }
}
