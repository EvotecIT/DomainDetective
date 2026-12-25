using DnsClientX;
using System;
using System.Collections.Generic;
using System.Net;

namespace DomainDetective.Tests;

public sealed class TestDnsPropagationReportAnalysis
{
    [Fact]
    public void DetectsNonPublicIpAndSplitHorizon()
    {
        var results = new List<DnsPropagationResult>
        {
            new DnsPropagationResult
            {
                RecordType = DnsRecordType.A,
                Duration = TimeSpan.FromMilliseconds(10),
                Success = true,
                Records = new[] { "10.0.0.1" },
                Server = new PublicDnsEntry
                {
                    IPAddress = IPAddress.Parse("1.1.1.1"),
                    HostName = "one.one.one.one"
                }
            },
            new DnsPropagationResult
            {
                RecordType = DnsRecordType.A,
                Duration = TimeSpan.FromMilliseconds(12),
                Success = true,
                Records = new[] { "93.184.216.34" },
                Server = new PublicDnsEntry
                {
                    IPAddress = IPAddress.Parse("8.8.8.8"),
                    HostName = "dns.google"
                }
            }
        };

        var report = new DnsPropagationReportAnalysis();
        report.Load("example.com", DnsRecordType.A, results);

        Assert.Contains(report.Assessments, a => a.Code == DnsPropagationCodes.NonPublicIpAddress);
        Assert.Contains(report.Assessments, a => a.Code == DnsPropagationCodes.SplitHorizonSuspected);
    }

    [Fact]
    public void ServersWithoutRecordsAnsweredAndSilentOnesDidNot()
    {
        DnsPropagationResult Result(int server, DnsResponseCode? status, params string[] records) => new() {
            Server = new PublicDnsEntry { IPAddress = IPAddress.Parse($"192.0.2.{server}") }, RecordType = DnsRecordType.A,
            Records = records, Success = records.Length > 0, Status = status
        };
        var report = new DnsPropagationReportAnalysis();
        report.Load("example.com", DnsRecordType.A, new[] { Result(1, DnsResponseCode.NXDomain), Result(2, DnsResponseCode.NoError), Result(3, null), Result(4, DnsResponseCode.ServerFailure) });

        Assert.True(report.QuerySucceeded);
        Assert.Equal(2, report.AnsweredCount);
        Assert.Equal(2, report.ErrorCount);
        Assert.Equal(1, report.DistinctAnswerSets);
        Assert.Contains(report.Assessments, a => a.Message.Contains("2 of 4 server(s) did not answer"));

        report.Load("example.com", DnsRecordType.A, new[] { Result(1, DnsResponseCode.NXDomain), Result(2, DnsResponseCode.NoError), Result(3, DnsResponseCode.NoError, "192.0.2.80") });
        Assert.Equal(2, report.DistinctAnswerSets);
        Assert.Null(report.MajorityAnswerSet);
        Assert.Equal(3, DomainDetective.Views.Converters.Convert(report).Results.Count(static result => result.Answered));
    }
}
