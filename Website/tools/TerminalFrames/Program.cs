using System.Globalization;
using TerminalFrames;

// The tool sits in Website/tools/TerminalFrames; the site folder is the first argument after the command.
if (args.Length < 2) {
    Console.Error.WriteLine("Usage: TerminalFrames <capture|verify|render|serve> <Website folder> [scene ...]");
    return 2;
}

// ConsoleMonster draws differently in CI and follows color settings, and recorded commands inherit this environment.
foreach (string name in Environment.GetEnvironmentVariables().Keys.Cast<string>().ToList()) {
    if (name.StartsWith("CONSOLEMONSTER_", StringComparison.Ordinal) && args[0] != "cli"
        || name is "CI" or "GITHUB_ACTIONS" or "TF_BUILD" or "BUILD_BUILDID" or "JENKINS_URL" or "GITLAB_CI" or "TEAMCITY_VERSION" or "NO_COLOR" or "COLORFGBG") {
        Environment.SetEnvironmentVariable(name, null);
    }
}

switch (args[0]) {
    case "capture":
        await new Capture(new Site(args[1])).RunAsync(args[2..]);
        return 0;
    case "verify":
        return await new Capture(new Site(args[1])).VerifyAsync(args[2..]) ? 0 : 1;
    case "render":
        Render.Run(new Site(args[1]));
        return 0;
    case "cli":
        // Started inside a recorded terminal: cli <example data folder> <delay per DNS answer in ms> <CLI arguments>
        ExampleData.Use(args[1], TimeSpan.FromMilliseconds(int.Parse(args[2], CultureInfo.InvariantCulture)));
        return await DomainDetective.CLI.Program.Main(args[3..]);
    case "serve":
        // For trying a command by hand: answers from the example zone until Enter is pressed.
        using (new ExampleDnsServer(Path.Combine(new Site(args[1]).Inputs, "zone.json"))) {
            Console.ReadLine();
        }
        return 0;
    default:
        Console.Error.WriteLine($"Unknown command '{args[0]}'.");
        return 2;
}
