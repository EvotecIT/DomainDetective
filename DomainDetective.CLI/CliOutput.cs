using ConsoleMonster.Output;

namespace DomainDetective.CLI;

/// <summary>
/// Where the CLI writes: results go to standard output; errors, warnings, notices and progress go to standard error, so
/// redirected output and <c>--json</c> hold only results. All text is literal, never markup.
/// </summary>
internal static class CliOutput {
    /// <summary>Reports a failure on standard error.</summary>
    internal static void Error(string message) => WriteStatus(message, StatusKind.Fail);

    /// <summary>Reports a problem that did not stop the command, on standard error.</summary>
    internal static void Warning(string message) => WriteStatus(message, StatusKind.Warn);

    /// <summary>Reports a side effect, such as a file that was written, on standard error.</summary>
    internal static void Note(string message) => WriteStatus(message, StatusKind.Info);

    /// <summary>Writes a completed action as the command's result.</summary>
    internal static void Success(string message) => Terminal.Write(new StatusList().Add(Markup.Escape(message), StatusKind.Pass));

    /// <summary>Writes one plain line of results.</summary>
    internal static void Line(string text) => Terminal.Write(TextBlock.Plain(text));

    /// <summary>Writes a titled list of names and values.</summary>
    internal static void WriteSummary(string title, KeyValueList values) => Terminal.Write(new Panel(values, Markup.Escape(title)));

    /// <summary>Runs work under a status line, on standard error when standard output is redirected.</summary>
    internal static async Task<T> RunWithStatusAsync<T>(string status, Func<StatusContext, Task<T>> work) {
        using (UseProgressTarget()) {
            return await Terminal.StatusAsync(Markup.Escape(status), work).ConfigureAwait(false);
        }
    }

    /// <summary>Sends live output to standard error while standard output is redirected.</summary>
    internal static IDisposable? UseProgressTarget() =>
        Console.IsOutputRedirected && Terminal.IsConsole(Terminal.Target) ? Terminal.Use(Terminal.ErrorTarget) : null;

    /// <summary>Whether a person can answer prompts here.</summary>
    internal static bool IsInteractive => !Console.IsInputRedirected && !Console.IsOutputRedirected;

    private static void WriteStatus(string message, StatusKind status) =>
        Terminal.WriteError(new StatusList().Add(Markup.Escape(message ?? string.Empty), status));
}
