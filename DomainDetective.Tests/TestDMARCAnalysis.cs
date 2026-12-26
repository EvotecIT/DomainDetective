using System;
using System.IO;
using System.Linq;
using DnsClientX;
using DomainDetective;
using Xunit.Sdk;

namespace DomainDetective.Tests {
public class TestDMARCAnalysis {
        [Fact]
        public async Task PolicyValuesAreNotCaseSensitive() {
            var health = new DomainHealthCheck();
            await health.CheckDMARC("v=DMARC1; p=Reject; sp=QUARANTINE; adkim=S; aspf=R");

            Assert.True(health.DmarcAnalysis.IsPolicyValid);
            Assert.Equal("reject", health.DmarcAnalysis.EffectivePolicyShort);
            Assert.Equal("quarantine", health.DmarcAnalysis.SubPolicyShort);
            Assert.True(health.DmarcAnalysis.ValidDkimAlignment);
        }

        [Fact]
        public async Task IgnoresUnrelatedTxtBeforeCountingDmarcPolicies() {
            var analysis = new DmarcAnalysis();
            var records = new[] {
                new DnsAnswer { Type = DnsRecordType.TXT, DataRaw = "unrelated=value" },
                new DnsAnswer { Type = DnsRecordType.TXT, DataRaw = "v=DMARC1; p=reject" }
            };

            await analysis.AnalyzeDmarcRecords(records, new InternalLogger(), "example.com");

            Assert.False(analysis.MultipleRecords);
            Assert.True(analysis.HasMandatoryTags);
            Assert.Equal("reject", analysis.PolicyShort);
        }

        [Fact]
        public async Task TestDMARCByString() {
            var dmarcRecord = "v=DMARC1; p=reject; rua=mailto:1012c7e7df7b474cb85c1c8d00cc1c1a@dmarc-reports.cloudflare.net,mailto:7kkoc19n@ag.eu.dmarcian.com,mailto:dmarc@evotec.pl; adkim=s; aspf=s;";
            var healthCheck = new DomainHealthCheck(DnsEndpoint.CloudflareWireFormat);
            healthCheck.Verbose = true;
            await healthCheck.CheckDMARC(dmarcRecord);
            Assert.True(healthCheck.DmarcAnalysis.Pct == 100);
            Assert.True(healthCheck.DmarcAnalysis.PolicyShort == "reject");
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua.Count == 3);
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua[0] == "1012c7e7df7b474cb85c1c8d00cc1c1a@dmarc-reports.cloudflare.net");
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua[1] == "7kkoc19n@ag.eu.dmarcian.com");
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua[2] == "dmarc@evotec.pl");
            Assert.True(healthCheck.DmarcAnalysis.DkimAShort == "s");
            Assert.True(healthCheck.DmarcAnalysis.SpfAShort == "s");
        }

        [Fact]
        public async Task TestDMARCByDomain() {
            var healthCheck = new DomainHealthCheck(DnsEndpoint.CloudflareWireFormat);
            healthCheck.Verbose = true;
            await healthCheck.Verify("evotec.pl", [HealthCheckType.DMARC]);
            if (!healthCheck.DmarcAnalysis.DmarcRecordExists) {
                return;
            }
            Assert.True(healthCheck.DmarcAnalysis.Pct == 100);
            Assert.True(healthCheck.DmarcAnalysis.PolicyShort == "reject");
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua.Count == 3);
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua[0] == "1012c7e7df7b474cb85c1c8d00cc1c1a@dmarc-reports.cloudflare.net");
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua[1] == "7kkoc19n@ag.eu.dmarcian.com");
            Assert.True(healthCheck.DmarcAnalysis.MailtoRua[2] == "dmarc@evotec.pl");
            Assert.True(healthCheck.DmarcAnalysis.DkimAShort == "s");
            Assert.True(healthCheck.DmarcAnalysis.SpfAShort == "s");
        }

        [Fact]
        public async Task TestPercentOutOfRange() {
            var dmarcRecord = "v=DMARC1; p=none; pct=500";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(dmarcRecord);
            Assert.Equal(100, healthCheck.DmarcAnalysis.Pct);
            Assert.Equal(500, healthCheck.DmarcAnalysis.OriginalPct);
            Assert.False(healthCheck.DmarcAnalysis.IsPctValid);
            Assert.Equal(
                "Percentage value must be between 0 and 100.",
                healthCheck.DmarcAnalysis.Percent);
        }

        [Fact]
        public async Task TestPercentNegative() {
            var dmarcRecord = "v=DMARC1; p=none; pct=-1";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(dmarcRecord);
            Assert.Equal(0, healthCheck.DmarcAnalysis.Pct);
            Assert.Equal(-1, healthCheck.DmarcAnalysis.OriginalPct);
            Assert.False(healthCheck.DmarcAnalysis.IsPctValid);
            Assert.Equal(
                "Percentage value must be between 0 and 100.",
                healthCheck.DmarcAnalysis.Percent);
        }

        [Fact]
        public async Task TestInvalidPolicy() {
            var dmarcRecord = "v=DMARC1; p=invalid";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(dmarcRecord);
            Assert.True(healthCheck.DmarcAnalysis.HasMandatoryTags);
            Assert.False(healthCheck.DmarcAnalysis.IsPolicyValid);
            Assert.Equal("invalid", healthCheck.DmarcAnalysis.PolicyShort);
            Assert.Equal("Unknown policy", healthCheck.DmarcAnalysis.Policy);
        }

        [Fact]
        public async Task TestMissingPolicyTag() {
            var dmarcRecord = "v=DMARC1; rua=mailto:test@example.com";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(dmarcRecord);
            Assert.False(healthCheck.DmarcAnalysis.HasMandatoryTags);
        }

        [Fact]
        public async Task ConcatenatesCharacterStringsWithinOneTxtRecord() {
            var answers = new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = "\"v=DMARC1; p=none;\" \"rua=mailto:test@example.com\"",
                    Type = DnsRecordType.TXT
                }
            };

            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(answers, new InternalLogger());

            Assert.True(analysis.DmarcRecordExists);
            Assert.Equal("v=DMARC1; p=none;rua=mailto:test@example.com", analysis.DmarcRecord);
            Assert.Equal("none", analysis.PolicyShort);
            Assert.Single(analysis.MailtoRua);
            Assert.Equal("test@example.com", analysis.MailtoRua[0]);
        }

        [Fact]
        public async Task MultipleDmarcRecordsDoNotProduceAnAppliedPolicy() {
            var answers = new[] {
                new DnsAnswer { DataRaw = "v=DMARC1; p=none", Type = DnsRecordType.TXT },
                new DnsAnswer { DataRaw = "v=DMARC1; p=reject", Type = DnsRecordType.TXT }
            };

            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(answers, new InternalLogger());

            Assert.True(analysis.MultipleRecords);
            Assert.False(analysis.HasMandatoryTags);
            Assert.False(analysis.IsPolicyValid);
            Assert.Equal(string.Empty, analysis.PolicyShort);
            Assert.Equal("Multiple DMARC records found; no policy can be applied.", analysis.Advisory);
        }

        [Fact]
        public async Task DetectMissingExternalAuthorization() {
            var answers = new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = "v=DMARC1; p=none; rua=mailto:reports@external.com",
                    Type = DnsRecordType.TXT
                }
            };

            var list = PublicSuffixList.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "public_suffix_list.dat"));
            string? queryName = null;
            var analysis = new DmarcAnalysis {
                DnsConfiguration = new DnsConfiguration(),
                QueryDnsOverride = (name, _) => {
                    queryName = name;
                    return Task.FromResult(Array.Empty<DnsAnswer>());
                }
            };
            await analysis.AnalyzeDmarcRecords(answers, new InternalLogger(), "example.com", list.GetRegistrableDomain);

            Assert.Equal("example.com._report._dmarc.external.com", queryName);
            Assert.True(analysis.ExternalReportAuthorization.ContainsKey("external.com"));
            Assert.False(analysis.ExternalReportAuthorization["external.com"]);
            // Reports to an unauthorised destination are lost, so that address is warned about.
            Assert.Contains(analysis.Assessments, a => a.Code == "DMARC.Report.ExternalUnauthorized" && a.Severity == AssessmentSeverity.Warning);
        }

        [Fact]
        public async Task VersionOnlyExternalAuthorizationIsAccepted() {
            var answers = new[] {
                new DnsAnswer {
                    DataRaw = "v=DMARC1; p=none; rua=mailto:reports@external.com",
                    Type = DnsRecordType.TXT
                }
            };
            var list = PublicSuffixList.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "public_suffix_list.dat"));
            var analysis = new DmarcAnalysis {
                QueryDnsOverride = (name, type) => Task.FromResult(
                    name == "example.com._report._dmarc.external.com" && type == DnsRecordType.TXT
                        ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "v=DMARC1" } }
                        : Array.Empty<DnsAnswer>())
            };

            await analysis.AnalyzeDmarcRecords(answers, new InternalLogger(), "example.com", list.GetRegistrableDomain);

            Assert.True(analysis.ExternalReportAuthorization["external.com"]);
            // An authorised destination is legitimate: no warning, only an informational note.
            Assert.DoesNotContain(analysis.Assessments, a => a.Code is "DMARC.Report.ExternalUnauthorized" or "DMARC.Alignment.Mismatch");
            Assert.Contains(analysis.Assessments, a => a.Code == "DMARC.Report.ExternalAuthorized" && a.Severity == AssessmentSeverity.Info);
        }

        [Fact]
        public async Task OrganizationalFallbackEvaluatesInheritedSubdomainPolicy() {
            var healthCheck = new DomainHealthCheck();
            healthCheck.DnsConfiguration.QueryDnsOverride = (name, type) => Task.FromResult(
                name == "_dmarc.example.com" && type == DnsRecordType.TXT
                    ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "v=DMARC1; p=none; sp=reject" } }
                    : Array.Empty<DnsAnswer>());

            await healthCheck.VerifyDMARC("mail.example.com");

            Assert.Equal("example.com", healthCheck.DmarcAnalysis.PolicyDomain);
            Assert.Equal("reject", healthCheck.DmarcAnalysis.SubPolicyShort);
            Assert.False(healthCheck.DmarcAnalysis.WeakPolicy);
        }

        [Fact]
        public async Task SameOrganizationalDomainDoesNotRequireExternalAuthorization() {
            var answers = new[] {
                new DnsAnswer { DataRaw = "v=DMARC1; p=none; rua=mailto:reports@reports.example.com", Type = DnsRecordType.TXT }
            };
            var list = PublicSuffixList.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "public_suffix_list.dat"));
            var queries = 0;
            var analysis = new DmarcAnalysis {
                QueryDnsOverride = (_, _) => {
                    queries++;
                    return Task.FromResult(Array.Empty<DnsAnswer>());
                }
            };

            await analysis.AnalyzeDmarcRecords(answers, new InternalLogger(), "mail.example.com", list.GetRegistrableDomain, "example.com");

            Assert.Equal(0, queries);
            Assert.Empty(analysis.ExternalReportAuthorization);
        }

        [Fact]
        public async Task WarnsOnMisalignedReportAddresses() {
            var record = new[] {
                new DnsAnswer {
                    DataRaw = "v=DMARC1; p=none; rua=mailto:reports@external.com",
                    Type = DnsRecordType.TXT
                }
            };

            var list = PublicSuffixList.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "public_suffix_list.dat"));
            var logger = new InternalLogger();
            var warnings = new List<LogEventArgs>();
            logger.OnWarningMessage += (_, e) => warnings.Add(e);
            var analysis = new DmarcAnalysis { QueryDnsOverride = (_, _) => Task.FromResult(Array.Empty<DnsAnswer>()) };
            await analysis.AnalyzeDmarcRecords(record, logger, "example.com", list.GetRegistrableDomain);

            Assert.Contains(warnings, w => w.FullMessage.Contains("reports@external.com") && w.FullMessage.Contains("example.com"));
        }

        [Fact]
        public async Task InvalidAlignmentFlags() {
            var dmarcRecord = "v=DMARC1; p=none; adkim=x; aspf=y";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(dmarcRecord);
            Assert.False(healthCheck.DmarcAnalysis.ValidDkimAlignment);
            Assert.False(healthCheck.DmarcAnalysis.ValidSpfAlignment);
            Assert.Equal("x", healthCheck.DmarcAnalysis.DkimAShort);
            Assert.Equal("y", healthCheck.DmarcAnalysis.SpfAShort);
        }

        [Fact]
        public async Task BadUrisSetInvalidFlag() {
            const string dmarcRecord =
                "v=DMARC1; p=none; rua=mailto:test@example.com,http://bad.example.com,mailto:invalid; ruf=https://reports.example.com";

            var logger = new InternalLogger();
            var warnings = new List<string>();
            logger.OnWarningMessage += (_, e) => warnings.Add(e.FullMessage);

            var healthCheck = new DomainHealthCheck(internalLogger: logger);
            await healthCheck.CheckDMARC(dmarcRecord);

            Assert.True(healthCheck.DmarcAnalysis.InvalidReportUri);
            Assert.Equal(new[] { "test@example.com" }, healthCheck.DmarcAnalysis.MailtoRua);
            Assert.Equal(new[] { "http://bad.example.com" }, healthCheck.DmarcAnalysis.HttpRua);
            Assert.Empty(healthCheck.DmarcAnalysis.MailtoRuf);
            Assert.Equal(new[] { "https://reports.example.com" }, healthCheck.DmarcAnalysis.HttpRuf);

            Assert.Contains(warnings, w => w.IndexOf("HTTP instead of HTTPS", StringComparison.OrdinalIgnoreCase) >= 0);
            Assert.Contains(warnings, w => w.IndexOf("not a valid email", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        [Fact]
        public async Task MissingSchemeTriggersWarning() {
            var dmarcRecord = "v=DMARC1; p=none; rua=reports.example.com";
            var logger = new InternalLogger();
            var warnings = new List<LogEventArgs>();
            logger.OnWarningMessage += (_, e) => warnings.Add(e);
            var healthCheck = new DomainHealthCheck(internalLogger: logger);
            await healthCheck.CheckDMARC(dmarcRecord);

            Assert.True(healthCheck.DmarcAnalysis.InvalidReportUri);
            Assert.Empty(healthCheck.DmarcAnalysis.MailtoRua);
            Assert.Empty(healthCheck.DmarcAnalysis.HttpRua);
            Assert.Contains(warnings, w => w.FullMessage.Contains("missing a scheme"));
        }

        [Fact]
        public async Task RufSizeWarningWhenTooLarge() {
            var dmarcRecord = "v=DMARC1; p=none; ruf=mailto:reports@example.com!20m";
            var logger = new InternalLogger();
            var warnings = new List<LogEventArgs>();
            logger.OnWarningMessage += (_, e) => warnings.Add(e);
            var healthCheck = new DomainHealthCheck(internalLogger: logger);

            await healthCheck.CheckDMARC(dmarcRecord);

            Assert.Single(healthCheck.DmarcAnalysis.MailtoRuf);
            Assert.Equal("reports@example.com", healthCheck.DmarcAnalysis.MailtoRuf[0]);
            Assert.Single(healthCheck.DmarcAnalysis.RufSizeLimits);
            Assert.Equal(20 * 1024 * 1024, healthCheck.DmarcAnalysis.RufSizeLimits[0]);
            Assert.Contains(warnings, w => w.FullMessage.Contains("10MB"));
        }

        [Fact]
        public async Task PercentEncodedAddressesAreDecoded() {
            var record = "v=DMARC1; p=none; rua=mailto:test%2Balias@example.com; ruf=mailto:test%2Bforensic@example.com";
            var healthCheck = new DomainHealthCheck();

            await healthCheck.CheckDMARC(record);

            Assert.Contains("test+alias@example.com", healthCheck.DmarcAnalysis.MailtoRua);
            Assert.Contains("test+forensic@example.com", healthCheck.DmarcAnalysis.MailtoRuf);
        }

        [Fact]
        public async Task InvalidSchemeSetsFlag() {
            var record = "v=DMARC1; p=none; rua=ftp://reports.example.com";
            var logger = new InternalLogger();
            var warnings = new List<LogEventArgs>();
            logger.OnWarningMessage += (_, e) => warnings.Add(e);
            var healthCheck = new DomainHealthCheck(internalLogger: logger);

            await healthCheck.CheckDMARC(record);

            Assert.True(healthCheck.DmarcAnalysis.InvalidReportUri);
            Assert.Empty(healthCheck.DmarcAnalysis.MailtoRua);
            Assert.Empty(healthCheck.DmarcAnalysis.HttpRua);
            Assert.Contains(warnings, w => w.FullMessage.Contains("missing a scheme"));
        }

        [Fact]
        public async Task UnknownTagsAreCollected() {
            var dmarcRecord = "v=DMARC1; p=none; foo=bar; test=ignored; x=y";
            var healthCheck = new DomainHealthCheck();

            await healthCheck.CheckDMARC(dmarcRecord);

            Assert.Contains("foo=bar", healthCheck.DmarcAnalysis.UnknownTags);
            Assert.Contains("test=ignored", healthCheck.DmarcAnalysis.UnknownTags);
            Assert.Contains("x=y", healthCheck.DmarcAnalysis.UnknownTags);
        }

        [Fact]
        public async Task DetectMultipleRecords() {
            var answers = new List<DnsAnswer> {
                new DnsAnswer { DataRaw = "v=DMARC1; p=none", Type = DnsRecordType.TXT },
                new DnsAnswer { DataRaw = "v=DMARC1; p=quarantine", Type = DnsRecordType.TXT }
            };

            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(answers, new InternalLogger());

            Assert.True(analysis.MultipleRecords);
        }

        [Fact]
        public async Task AlignmentStrictVsRelaxed() {
            var list = PublicSuffixList.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "public_suffix_list.dat"));

            var strictRecord = new List<DnsAnswer> {
                new DnsAnswer { DataRaw = "v=DMARC1; p=reject; adkim=s; aspf=s", Type = DnsRecordType.TXT }
            };
            var analysisStrict = new DmarcAnalysis();
            await analysisStrict.AnalyzeDmarcRecords(strictRecord, new InternalLogger());
            analysisStrict.EvaluateAlignment("mail.example.com", "bounce.example.com", "example.com", list.GetRegistrableDomain);
            Assert.False(analysisStrict.SpfAligned);
            Assert.False(analysisStrict.DkimAligned);

            var relaxedRecord = new List<DnsAnswer> {
                new DnsAnswer { DataRaw = "v=DMARC1; p=reject; adkim=r; aspf=r", Type = DnsRecordType.TXT }
            };
            var analysisRelaxed = new DmarcAnalysis();
            await analysisRelaxed.AnalyzeDmarcRecords(relaxedRecord, new InternalLogger());
            analysisRelaxed.EvaluateAlignment("mail.example.com", "bounce.example.com", "example.com", list.GetRegistrableDomain);
            Assert.True(analysisRelaxed.SpfAligned);
            Assert.True(analysisRelaxed.DkimAligned);
        }

        [Fact]
        public async Task AlignmentUsesPublicSuffixForMultiLabelTld() {
            var list = PublicSuffixList.Load(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "public_suffix_list.dat"));
            var record = new[] { new DnsAnswer { DataRaw = "v=DMARC1; p=reject", Type = DnsRecordType.TXT } };
            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(record, new InternalLogger());

            analysis.EvaluateAlignment("mail.example.co.uk", "bounce.example.co.uk", "example.co.uk", list.GetRegistrableDomain);

            Assert.True(analysis.SpfAligned);
            Assert.True(analysis.DkimAligned);
        }

        [Theory]
        [InlineData("v=DMARC1; p=none", false, true)]
        [InlineData("v=DMARC1; p=quarantine", false, false)]
        [InlineData("v=DMARC1; p=reject; sp=none", true, true)]
        public async Task EvaluatePolicyStrengthFlagsWeakPolicy(string record, bool checkSub, bool expected) {
            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(new[] { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } }, new InternalLogger());
            analysis.EvaluatePolicyStrength(checkSub);

            Assert.Equal(expected, analysis.WeakPolicy);
            if (expected) {
                Assert.Equal("Consider quarantine or reject.", analysis.PolicyRecommendation);
            } else {
                Assert.Equal(string.Empty, analysis.PolicyRecommendation);
            }
        }

        [Fact]
        public async Task AlignmentModeTranslation() {
            var record = new[] {
                new DnsAnswer { DataRaw = "v=DMARC1; p=reject; adkim=s; aspf=r", Type = DnsRecordType.TXT }
            };

            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(record, new InternalLogger());

            Assert.Equal("Strict", analysis.DkimAlignment);
            Assert.Equal("Relaxed", analysis.SpfAlignment);

            var defaultRecord = new[] {
                new DnsAnswer { DataRaw = "v=DMARC1; p=reject", Type = DnsRecordType.TXT }
            };
            var analysisDefault = new DmarcAnalysis();
            await analysisDefault.AnalyzeDmarcRecords(defaultRecord, new InternalLogger());

            Assert.Equal("Relaxed (defaulted)", analysisDefault.DkimAlignment);
            Assert.Equal("Relaxed (defaulted)", analysisDefault.SpfAlignment);
        }

        [Fact]
        public async Task SubPolicyDefaultsToDomainPolicy() {
            var record = new[] {
                new DnsAnswer { DataRaw = "v=DMARC1; p=quarantine", Type = DnsRecordType.TXT }
            };

            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(record, new InternalLogger());

            Assert.Equal("quarantine", analysis.PolicyShort);
            Assert.True(string.IsNullOrEmpty(analysis.SubPolicyShort));
            Assert.Equal("Quarantine (inherited)", analysis.SubPolicy);
        }

        [Fact]
        public async Task TrailingWhitespaceNotCountedTowardsLimit() {
            var record = "v=DMARC1; p=none " + new string('a', 238) + "  ";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(record);

            Assert.False(healthCheck.DmarcAnalysis.ExceedsCharacterLimit);
        }

        [Fact]
        public async Task CombinedTxtPolicyHasNo255CharacterCeiling() {
            var record = "v=DMARC1; p=none; x=" + new string('a', 300);
            var healthCheck = new DomainHealthCheck();
            await healthCheck.DmarcAnalysis.AnalyzeDmarcRecords(new[] {
                new DnsAnswer { Type = DnsRecordType.TXT,
                    DataRaw = "\"" + record.Substring(0, 200) + "\" \"" + record.Substring(200) + "\"" }
            }, new InternalLogger());

            Assert.Equal(record, healthCheck.DmarcAnalysis.DmarcRecord);
            Assert.True(healthCheck.DmarcAnalysis.IsPolicyValid);
            Assert.False(healthCheck.DmarcAnalysis.ExceedsCharacterLimit);
            Assert.DoesNotContain(healthCheck.DmarcAnalysis.Assessments, a => a.Code == DmarcCodes.RecordLengthExceeds);
        }

        [Fact]
        public async Task RecognizesDmarcBisTags() {
            var record = "v=DMARC1; p=reject; np=none; psd=n; rfb=1";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(record);
            Assert.Equal("none", healthCheck.DmarcAnalysis.NonexistentPolicyShort);
            Assert.Equal("n", healthCheck.DmarcAnalysis.PublicSuffixPolicyShort);
            Assert.Equal("Organizational domain", healthCheck.DmarcAnalysis.PublicSuffixPolicy);
            Assert.Equal("1", healthCheck.DmarcAnalysis.RfbShort);
            Assert.DoesNotContain("np=none", healthCheck.DmarcAnalysis.UnknownTags);
        }

        [Fact]
        public async Task FlagsDeprecatedTags() {
            var record = "v=DMARC1; p=none; pct=50; rf=afrf";
            var healthCheck = new DomainHealthCheck();
            await healthCheck.CheckDMARC(record);
            Assert.Contains("pct=50", healthCheck.DmarcAnalysis.DeprecatedTags);
            Assert.Contains("rf=afrf", healthCheck.DmarcAnalysis.DeprecatedTags);
        }

        [Fact]
        public async Task InvalidReportingIntervalDefaultsToOneDay() {
            var record = "v=DMARC1; p=none; ri=bad";
            var logger = new InternalLogger();
            var warnings = new List<LogEventArgs>();
            logger.OnWarningMessage += (_, e) => warnings.Add(e);
            var healthCheck = new DomainHealthCheck(internalLogger: logger);

            await healthCheck.CheckDMARC(record);

            Assert.Equal("86400", healthCheck.DmarcAnalysis.ReportingIntervalShort);
            Assert.Contains(warnings, w => w.FullMessage.Contains("Invalid reporting interval"));
            Assert.Equal("1 days", healthCheck.DmarcAnalysis.ReportingInterval);
        }

        [Fact]
        public async Task AdvisoryWarnsWhenMissingRecord() {
            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(Array.Empty<DnsAnswer>(), new InternalLogger());
            analysis.EvaluatePolicyStrength();
            Assert.Equal("No DMARC record found.", analysis.Advisory);
        }

        [Fact]
        public async Task AdvisoryReportsPolicy() {
            var answers = new[] { new DnsAnswer { DataRaw = "v=DMARC1; p=reject", Type = DnsRecordType.TXT } };
            var analysis = new DmarcAnalysis();
            await analysis.AnalyzeDmarcRecords(answers, new InternalLogger());
            analysis.EvaluatePolicyStrength();
            Assert.Equal("DMARC policy reject in effect.", analysis.Advisory);
        }
    }
}
