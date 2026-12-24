namespace DomainDetective.CLI.Wizard;

/// <summary>Tells a finding in the chosen narration style, for the live narration of a scan.</summary>
internal static class PersonaFormatter {
    /// <summary>Reads a <c>--persona</c> value.</summary>
    internal static PersonaKind Parse(string? name) =>
        Enum.TryParse(name, true, out PersonaKind persona) && Enum.IsDefined(persona) ? persona : PersonaKind.Business;

    /// <summary>One line of markup; text from the scanned domain is always escaped.</summary>
    internal static string Format(Assessment assessment, PersonaKind persona) {
        (string title, string phrase) = AssessmentNarrator.NarrateParts(assessment, persona);
        string token = assessment.Severity switch {
            AssessmentSeverity.Error => "fail",
            AssessmentSeverity.Warning => "warn",
            _ => "info"
        };
        string category = string.IsNullOrEmpty(assessment.Category) ? string.Empty : $"[{token}]{Escape(assessment.Category)}:[/] ";
        string target = string.IsNullOrWhiteSpace(assessment.Target) ? string.Empty : $"[muted]({Escape(assessment.Target)})[/] ";
        string flair = string.IsNullOrWhiteSpace(phrase) ? string.Empty : $" [muted]· {Escape(phrase)}[/]";
        return category + target + Escape(title) + flair;
    }

    private static string Escape(string? text) =>
        Markup.Escape(string.Join(' ', (text ?? string.Empty).Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)));
}
