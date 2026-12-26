namespace DomainDetective.CLI;

/// <summary>Declares each command: its names, options, examples and the action it runs.</summary>
internal static partial class CommandBindings {
    /// <summary>Every command, in the order help lists them.</summary>
    internal static IEnumerable<Command> CreateAll() {
        yield return CreateWizardScan();
        yield return CreateCheckDomain();
        yield return CreateDesiredState();
        yield return CreateGenerateReport();
        yield return CreateCompareReports();
        yield return CreateAnalyzeMessageHeader();
        yield return CreateAnalyzeArc();
        yield return CreateBuildDmarc();
        yield return CreateTestSmimea();
        yield return CreateValidateEmail();
        yield return CreateSpfTestHost();
        yield return CreateAnalyzeDnsTunneling();
        yield return CreateDnsPropagation();
        yield return CreateDnsBenchmark();
        yield return CreateTestOpenResolver();
        yield return CreateTestNtpServer();
        yield return CreateTestTlsCiphers();
        yield return CreateTestTakeover();
        yield return CreateRefreshSuffixList();
        yield return CreateSearchDomain();
        yield return CreateSearchEngineInfo();
        yield return CreateSuggestDomain();
        yield return CreateWhois();
        yield return CreateTestRpki();
        yield return CreateTestRdap();
        yield return CreateTestRdapIp();
        yield return CreateTestRdapAs();
        yield return CreateTestRdapEntity();
        yield return CreateTestRdapNameserver();
        yield return CreateCertificateInventoryCapture();
        yield return CreateCertificateInventorySnapshots();
        yield return CreateCertificateInventoryCtDiagnostics();
        yield return CreateCertificateInventoryCtHealth();
        yield return CreateCertificateInventorySummary();
        yield return CreateCertificateInventoryQuery();
        yield return CreateCertificateInventoryDrift();
        yield return CreateCertificateInventoryDiff();
        yield return CreateCertificateInventoryRisk();
        yield return CreateCertificateInventoryPolicy();
        yield return CreateCertificateInventoryPolicyDrift();
        yield return CreateCertificateInventoryReuse();
        yield return CreateImportDmarcForensic();
        yield return CreateImportDmarcAggregateSnapshot();
        yield return CreateImportTlsRptReportSnapshot();
        yield return CreateImportRegistrationSnapshot();
        yield return CreateRunsList();
        yield return CreateRunsOpen();
    }
}
