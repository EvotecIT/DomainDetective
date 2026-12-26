using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using DomainDetective.Views;

namespace DomainDetective.Tests;

[Collection("HttpListener")]
public class TestHttpRefusedRequests {
    [Theory]
    [InlineData(403, HttpCodes.NotChecked, GradeLevel.Unknown)]
    [InlineData(503, HttpCodes.StatusNotSuccessful, GradeLevel.F)]
    public async Task ErrorPageSaysNothingAboutTheHeadersOfTheSite(int status, string code, GradeLevel grade) {
        var reservation = new TcpListener(IPAddress.Loopback, 0);
        reservation.Start();
        var origin = $"http://127.0.0.1:{((IPEndPoint)reservation.LocalEndpoint).Port}/";
        reservation.Stop();
        using var listener = new HttpListener();
        listener.Prefixes.Add(origin);
        listener.Start();
        string? userAgent = null;
        var server = Task.Run(async () => {
            var context = await listener.GetContextAsync();
            userAgent = context.Request.UserAgent;
            context.Response.StatusCode = status;
            context.Response.Close(System.Text.Encoding.UTF8.GetBytes("<form action=\"http://example.test/\">"), false);
        });

        var analysis = new HttpAnalysis();
        await analysis.AnalyzeUrl(origin, checkHsts: true, logger: new InternalLogger(), collectHeaders: true, captureBody: true);
        await server;

        Assert.False(string.IsNullOrWhiteSpace(userAgent));
        var finding = Assert.Single(analysis.Assessments, static a => a.Severity != AssessmentSeverity.Info);
        Assert.Equal(code, finding.Code);
        Assert.Contains(status.ToString(), finding.Message);
        Assert.Empty(analysis.MissingSecurityHeaders);
        Assert.Equal(grade, Converters.Convert(analysis).Grade);
    }
}
