using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Views;

namespace DomainDetective.Tests;

public class TestHttpRefusedRequests {
    [Theory]
    [InlineData(403, HttpCodes.NotChecked, GradeLevel.Unknown)]
    [InlineData(503, HttpCodes.StatusNotSuccessful, GradeLevel.F)]
    public async Task ErrorPageSaysNothingAboutTheHeadersOfTheSite(int status, string code, GradeLevel grade) {
        string? userAgent = null;
        var analysis = new HttpAnalysis {
            HttpHandlerFactory = () => new RefusingHandler(request => {
                userAgent ??= request.Headers.UserAgent.ToString();
                return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent("<form action=\"http://example.test/\">") };
            })
        };
        // Insecure forms are only looked for on HTTPS pages.
        await analysis.AnalyzeUrl("https://example.test/", checkHsts: true, logger: new InternalLogger(), collectHeaders: true, captureBody: true);

        Assert.False(string.IsNullOrWhiteSpace(userAgent));
        var finding = Assert.Single(analysis.Assessments, static a => a.Severity != AssessmentSeverity.Info);
        Assert.Equal(code, finding.Code);
        Assert.Contains(status.ToString(), finding.Message);
        Assert.Empty(analysis.MissingSecurityHeaders);
        Assert.Equal(0, analysis.InsecureFormsCount);
        var view = Converters.Convert(analysis);
        Assert.Equal(grade, view.Grade);
        Assert.Contains("forms not checked; missing not checked", view.Summary);
    }

    private sealed class RefusingHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            var response = respond(request);
            response.RequestMessage = request;
            return Task.FromResult(response);
        }
    }
}
