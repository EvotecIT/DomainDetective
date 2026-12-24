using ConsoleMonster.Capabilities;
using DomainDetective.Pgp;
using DomainDetective.Visual;

namespace DomainDetective.CLI;

internal static class Program {
    private static readonly string[] NoColorNames = { "--no-color", "--no-ansi" };
    private static readonly string[] RootOptions = { "--help", "-h", "-?", "/?", "--version" };

    public static async Task<int> Main(string[] args) {
        DomainDetectivePgpRegistration.Register();
        DomainDetectiveVisualRegistration.Register();

        // Domain names and report symbols need Unicode in both directions; some hosts do not allow the change.
        try {
            Console.OutputEncoding = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
            Console.InputEncoding = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        } catch (Exception ex) when (ex is IOException or PlatformNotSupportedException) {
        }

        return await CreateApp().RunAsync(Normalize(args, CliOutput.IsInteractive)).ConfigureAwait(false);
    }

    /// <summary>Builds the application with every command.</summary>
    internal static CommandApp CreateApp() {
        var app = new CommandApp("DomainDetective", "Check the DNS, email, web and certificate security of a domain.") {
            IgnoreCase = true,
            ExceptionHandler = static (exception, _) => Report(exception)
        };
        app.UseAssemblyVersion();
        app.Examples.Add(new CommandExample("DomainDetective check example.com"));
        app.Examples.Add(new CommandExample("DomainDetective wizard --domain example.com"));
        app.Examples.Add(new CommandExample("DomainDetective report example.com --format html"));
        var noColor = new Option<bool>(NoColorNames[0], NoColorNames[1]) { Recursive = true, Description = "Write without colors." };
        app.Add(noColor);
        app.Use(async (context, next) => {
            bool plain = context.ParseResult.GetValue(noColor);
            using (Terminal.UseProfilePolicy(profile => plain ? profile.WithColorDepth(ColorDepth.None) : profile)) {
                return await next().ConfigureAwait(false);
            }
        });
        foreach (Command command in CommandBindings.CreateAll()) {
            app.Add(command);
        }
        return app;
    }

    /// <summary>
    /// Starts the guided scan when nothing was asked for and a person is there to answer, and lets the scan options be
    /// used without naming the command (<c>DomainDetective --domain example.com</c>).
    /// </summary>
    internal static string[] Normalize(string[] args, bool interactive) {
        if (args.Length == 0) {
            return interactive ? new[] { "wizard", "--interactive", "--pause-exit" } : new[] { "--help" };
        }
        string? first = args.FirstOrDefault(arg => !NoColorNames.Contains(arg, StringComparer.OrdinalIgnoreCase));
        return first != null && first.StartsWith('-') && !RootOptions.Contains(first, StringComparer.OrdinalIgnoreCase)
            ? args.Prepend("wizard").ToArray()
            : args;
    }

    private static int Report(Exception exception) {
        switch (exception) {
            case OperationCanceledException:
                CliOutput.Warning("Canceled.");
                return ExitCode.Cancelled;
            case CliUsageException or PromptUnavailableException:
                CliOutput.Error(exception.Message);
                return ExitCode.Usage;
            default:
                CliOutput.Error(exception.Message);
                return ExitCode.Failure;
        }
    }
}
