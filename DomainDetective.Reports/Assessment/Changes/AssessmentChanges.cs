using System;
using System.Collections.Generic;

namespace DomainDetective.Reports;

/// <summary>Whether a change is good news.</summary>
public enum ChangeDirection {
    /// <summary>Different, but neither better nor worse, such as another mail provider.</summary>
    Neutral,
    /// <summary>The domain is in a better state than before.</summary>
    Better,
    /// <summary>The domain is in a worse state than before.</summary>
    Worse,
    /// <summary>One of the two results lacked evidence, or its source returns other data each time, so it is not known whether the domain itself changed.</summary>
    Unknown
}

/// <summary>How soon somebody should look at a change.</summary>
public enum ChangeImportance {
    /// <summary>Good to know.</summary>
    Low,
    /// <summary>Worth checking: a new warning, or a change to a setting that controls the domain.</summary>
    Medium,
    /// <summary>Needs attention: something that worked is now broken or unsafe.</summary>
    High
}

/// <summary>What a single change is about.</summary>
public enum ChangeKind {
    /// <summary>A key number or setting, such as the DMARC policy.</summary>
    Metric,
    /// <summary>A warning or error that was not there before.</summary>
    FindingAdded,
    /// <summary>A warning or error that is gone.</summary>
    FindingResolved,
    /// <summary>A finding that is now more or less severe.</summary>
    FindingSeverity,
    /// <summary>A published record, or an entry in a list or table of evidence.</summary>
    Evidence
}

/// <summary>What changed between two assessments, with the changes that matter most first.</summary>
public sealed class AssessmentChanges {
    /// <summary>When the earlier assessment was made.</summary>
    public DateTimeOffset PreviousGeneratedAtUtc { get; set; }

    /// <summary>When the later assessment was made.</summary>
    public DateTimeOffset CurrentGeneratedAtUtc { get; set; }

    /// <summary>Domains in both assessments, with their scores.</summary>
    public List<DomainScoreChange> Domains { get; set; } = new();

    /// <summary>Domains only the later assessment covers.</summary>
    public List<string> AddedDomains { get; set; } = new();

    /// <summary>Domains only the earlier assessment covers.</summary>
    public List<string> RemovedDomains { get; set; } = new();

    /// <summary>Checks whose result changed. The most important come first.</summary>
    public List<CheckChange> Changes { get; set; } = new();
}

/// <summary>The scores of a domain in both assessments.</summary>
public sealed class DomainScoreChange {
    /// <summary>Domain name.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Earlier score (0–100); null when there was none.</summary>
    public int? PreviousScore { get; set; }

    /// <summary>Later score (0–100); null when there is none.</summary>
    public int? CurrentScore { get; set; }

    /// <summary>Earlier grade.</summary>
    public string PreviousGrade { get; set; } = "-";

    /// <summary>Later grade.</summary>
    public string CurrentGrade { get; set; } = "-";

    /// <summary>Keys of checks that ran for only one of the assessments, so they could not be compared.</summary>
    public List<string> NotCompared { get; set; } = new();
}

/// <summary>A check whose result changed.</summary>
public sealed class CheckChange {
    /// <summary>Domain name.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Key of the check, for example <c>dmarc</c>.</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>Health check, when known.</summary>
    public HealthCheckType? Check { get; set; }

    /// <summary>Short title, for example "DMARC".</summary>
    public string Title { get; set; } = string.Empty;

    /// <summary>Area the check belongs to.</summary>
    public AnalysisArea Area { get; set; }

    /// <summary>Earlier outcome.</summary>
    public CheckOutcome PreviousOutcome { get; set; }

    /// <summary>Later outcome.</summary>
    public CheckOutcome CurrentOutcome { get; set; }

    /// <summary>Whether the change is good news.</summary>
    public ChangeDirection Direction { get; set; }

    /// <summary>How soon somebody should look at it.</summary>
    public ChangeImportance Importance { get; set; }

    /// <summary>The change in one line, for a list or a notification.</summary>
    public string Summary { get; set; } = string.Empty;

    /// <summary>Every difference. Empty when one of the results lacks evidence and nothing can be said.</summary>
    public List<ChangeDetail> Details { get; set; } = new();
}

/// <summary>One difference within a check.</summary>
public sealed class ChangeDetail {
    /// <summary>What the difference is about.</summary>
    public ChangeKind Kind { get; set; }

    /// <summary>Name of the number, record or list; for a finding, its message.</summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>Earlier value; null when there was none.</summary>
    public string? Previous { get; set; }

    /// <summary>Later value; null when there is none.</summary>
    public string? Current { get; set; }

    /// <summary>Finding code, when there is one.</summary>
    public string? Code { get; set; }

    /// <summary>Record, host or selector a finding applies to.</summary>
    public string? Target { get; set; }

    /// <summary>Whether the difference is good news.</summary>
    public ChangeDirection Direction { get; set; }

    /// <summary>How soon somebody should look at it.</summary>
    public ChangeImportance Importance { get; set; }
}
