using System.Linq;
using System.Net;
using System.Net.Http;

namespace DomainDetective.Tests;

public class TestHttpCookies {
    [Theory]
    [InlineData("sessionid=1; Secure; HttpOnly; SameSite=Lax", true, "")]
    [InlineData("sessionid=1; HttpOnly", true, "HTTP.Cookie.NotSecure")]
    [InlineData("sessionid=1; HttpOnly", false, "")]
    [InlineData("sessionid=1; Secure", true, "HTTP.Cookie.NotHttpOnly")]
    [InlineData("theme=dark; Secure", true, "")]
    [InlineData("XSRF-TOKEN=1; Secure", true, "")]
    [InlineData("a=1; SameSite=None", true, "HTTP.Cookie.Rejected")]
    [InlineData("__Host-a=1; Secure; Path=/", true, "")]
    [InlineData("__Host-a=1; Secure; Path=/; Domain=example.com", true, "HTTP.Cookie.Rejected")]
    [InlineData("__Secure-a=1", true, "HTTP.Cookie.Rejected")]
    [InlineData("__Secure-id=1; Secure; HttpOnly", false, "HTTP.Cookie.Rejected")]
    [InlineData("sessionid=; Max-Age=0", true, "")]
    [InlineData("sessionid=; Max-Age=invalid; Expires=Thu, 01 Jan 1970 00:00:00 GMT", true, "")]
    [InlineData("sessionid=1; HttpOnly; Max-Age=99999999999999", true, "HTTP.Cookie.NotSecure")]
    [InlineData("sessionid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT", true, "")]
    public void MissingProtectionsAreReported(string header, bool https, string expected) => Check(expected, https, null, header);

    [Fact]
    public void ARejectedCookieDoesNotHideAnotherWithTheSameName() =>
        Check("HTTP.Cookie.Rejected,HTTP.Cookie.NotSecure", true, null, "id=1; Path=/; HttpOnly", "id=2; Path=/legacy; HttpOnly; SameSite=None");

    [Fact]
    public void TheLocalComputerMaySetSecureCookiesWithoutHttps() => Check(string.Empty, false, "http://localhost/", "id=1; Secure; HttpOnly");

    private static void Check(string expected, bool https, string? address, params string[] headers) {
        var analysis = new HttpAnalysis();
        var logger = new InternalLogger();
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        if (address != null) { response.RequestMessage = new HttpRequestMessage(HttpMethod.Get, address); }
        response.Headers.TryAddWithoutValidation("Set-Cookie", headers);

        using (AssessmentCollector.ForAnalysis(logger, analysis, category: "HTTP", target: "example.com")) {
            analysis.CheckCookies(response, https, logger);
        }

        Assert.Equal(expected, string.Join(",", analysis.Assessments.Select(finding => finding.Code)));
        Assert.DoesNotContain(analysis.Cookies, cookie => cookie.Name.Contains('='));
    }
}
