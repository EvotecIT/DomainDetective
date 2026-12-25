using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ConsoleMonster.Canvas;
using ConsoleMonster.Export;
using ConsoleMonster.Sessions;

namespace TerminalFrames;

/// <summary>Runs every scene in a real terminal of a fixed size with ConsoleMonster's session recorder.</summary>
internal sealed partial class Capture(Site site) {
    private const long Readable = 250; // milliseconds
    private static readonly TimeSpan Quiet = TimeSpan.FromMilliseconds(60);
    private static readonly TimeSpan NoAnswer = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(3);

    /// <summary>Records scenes. A recording that looks the same as the committed one, apart from dates, is left alone.</summary>
    internal Task RunAsync(string[] ids) => EachAsync(ids, static _ => true, (scene, name, recorded, committed) => {
        if (File.Exists(committed) && Difference(scene, committed, recorded) == null) {
            Console.WriteLine($"same     {name}");
            return;
        }
        Directory.CreateDirectory(site.Recordings);
        File.WriteAllText(committed, Portable(File.ReadAllText(recorded)));
        Console.WriteLine($"recorded {name}");
    });

    /// <summary>Records the CLI scenes again and reports the ones that no longer look like the committed recordings.</summary>
    internal async Task<bool> VerifyAsync(string[] ids) {
        int different = 0;
        // DnsClientX scenes need the released module, so they are only recorded on request.
        await EachAsync(ids, static scene => !scene.DnsClientX, (scene, name, recorded, committed) => {
            string? difference = File.Exists(committed) ? Difference(scene, committed, recorded) : "there is no committed recording";
            if (difference != null) {
                Interlocked.Increment(ref different);
                Console.Error.WriteLine($"{name}: {difference}");
            }
        }).ConfigureAwait(false);
        Console.WriteLine(different == 0 ? "The recordings match what the CLI draws." : $"{different} recordings are out of date. Run capture and render, and commit the result.");
        return different == 0;
    }

    private async Task EachAsync(string[] ids, Func<Scene, bool> include, Action<Scene, string, string, string> done) {
        string folder = Directory.CreateTempSubdirectory("terminal-frames-").FullName;
        try {
            string data = Path.Combine(folder, "data");
            await ExampleData.PrepareAsync(site.Inputs, data).ConfigureAwait(false);
            var jobs = (from scene in site.Scenes
                       where include(scene) && (ids.Length == 0 || ids.Contains(scene.Id))
                       from shape in Site.ShapesOf(scene)
                       from theme in scene.Themes
                       select (scene, shape, theme)).ToList();
            using ExampleDnsServer? server = jobs.Exists(static job => job.scene.DnsClientX) ? new ExampleDnsServer(Path.Combine(data, "zone.json")) : null;
            await Parallel.ForEachAsync(jobs, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (job, _) => {
                string name = Site.Name(job.scene, job.shape, job.theme);
                string path = Path.Combine(folder, name + ".cast");
                await Task.Run(() => Record(job.scene, job.shape, job.theme, data, path), CancellationToken.None).ConfigureAwait(false);
                done(job.scene, name, path, Path.Combine(site.Recordings, name + ".cast"));
            }).ConfigureAwait(false);
        } finally {
            Directory.Delete(folder, recursive: true);
        }
    }

    private static void Record(Scene scene, Shape shape, string theme, string data, string path) {
        var options = new SessionRecordingOptions {
            Shell = Environment.ProcessPath, Title = scene.Title, Width = shape.Columns, Height = shape.Rows, WorkingDirectory = data,
            RecordingPath = path, Timeout = Limit, SessionTimeout = Limit, RespondToCursorQueries = true
        };
        var arguments = new List<string>();
        if (scene.DnsClientX) {
            options.Shell = "pwsh";
            arguments.AddRange(new[] { "-NoLogo", "-NoProfile", "-Command", scene.PowerShell! });
        } else {
            // "dotnet run" starts the built executable; "dotnet TerminalFrames.dll" needs the assembly named first.
            if (Path.GetFileNameWithoutExtension(options.Shell) == "dotnet") {
                arguments.Add(typeof(Capture).Assembly.Location);
            }
            arguments.AddRange(new[] { "cli", data, scene.Delay.ToString(CultureInfo.InvariantCulture) });
            arguments.AddRange(scene.Cli!.Split(' '));
        }
        arguments.ForEach(options.Arguments.Add);
        foreach ((string key, string value) in new[] {
            ("CONSOLEMONSTER_COLOR", "truecolor"), ("CONSOLEMONSTER_GLYPHS", "full"), ("CONSOLEMONSTER_THEME", theme), ("CONSOLEMONSTER_CULTURE", "en-US"),
            ("TZ", "UTC"), ("TERM", "xterm-256color")
        }) {
            options.Environment[key] = value;
        }
        if (!scene.DnsClientX) {
            // The CLI remembers scanned domains. Every recording starts with an empty profile and leaves the real one alone;
            // on macOS .NET finds the profile through CFFIXED_USER_HOME instead of HOME. PowerShell keeps the real profile,
            // because modules installed for the current user are in it.
            string profile = Directory.CreateDirectory(Path.ChangeExtension(path, ".profile")).FullName;
            foreach (string key in new[] { "HOME", "CFFIXED_USER_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME" }) {
                options.Environment[key] = profile;
            }
        }
        long drawn = 0;
        using SessionRecorder recorder = SessionRecorder.Start(options, _ => Interlocked.Exchange(ref drawn, Stopwatch.GetTimestamp()));
        long pressed = 0;
        try {
            foreach (string key in scene.Keys ?? Array.Empty<string>()) {
                if (key.StartsWith("wait:", StringComparison.Ordinal)) {
                    recorder.WaitForOutput(key[5..], Limit);
                } else if (key.StartsWith("type:", StringComparison.Ordinal)) {
                    foreach (char letter in key[5..]) {
                        Press(70, letter.ToString());
                    }
                } else {
                    Press(scene.KeyDelay, key switch {
                        "down" => "\u001b[B", "up" => "\u001b[A", "tab" => "\t", "enter" => "\r", "escape" => "\u001b", "space" => " ",
                        _ => throw new InvalidOperationException($"{scene.Id} presses the unknown key '{key}'.")
                    });
                }
            }
            recorder.WaitForExit();
        } catch (TimeoutException exception) {
            throw new InvalidOperationException($"{scene.Id} took too long. Its last screen:\n{SessionRecording.Read(path).FinalFrame().ToPlainText()}", exception);
        }
        if (recorder.ExitCode != 0) {
            throw new InvalidOperationException($"{scene.Id} ended with exit code {recorder.ExitCode}:\n{SessionRecording.Read(path).ToText()}");
        }

        // The next key waits until the last one has been drawn, so a slow computer shows the same screens as a fast one.
        void Press(int delay, string input) {
            var waited = Stopwatch.StartNew();
            while (waited.Elapsed < NoAnswer && !recorder.HasExited
                && (Interlocked.Read(ref drawn) <= pressed || Stopwatch.GetElapsedTime(Interlocked.Read(ref drawn)) < Quiet)) {
                Thread.Sleep(10);
            }
            recorder.SendInputAfter(TimeSpan.FromMilliseconds(delay), string.Empty);
            pressed = Stopwatch.GetTimestamp();
            recorder.SendInput(input);
        }
    }

    /// <summary>Leaves the recording machine's name and the recording time out of the committed file.</summary>
    private static string Portable(string cast) {
        int end = cast.IndexOf('\n');
        JsonObject header = JsonNode.Parse(cast[..end])!.AsObject();
        header.Remove("timestamp");
        header.Remove("consolemonster");
        return header.ToJsonString() + cast[end..];
    }

    /// <summary>The first row that differs in text or style once dates and times are left out, or null.</summary>
    private static string? Difference(Scene scene, string committed, string recorded) {
        SessionRecording was = SessionRecording.Read(committed);
        SessionRecording now = SessionRecording.Read(recorded);
        return Difference(Render.Picture(scene, was), Render.Picture(scene, now)) ?? (scene.IsReplay
            ? DifferentScreen(was, now, static _ => true, "no longer appears")
            // While checks run, how long a screen stays depends on the computer, so only scenes without that can report new screens.
                ?? (scene.Delay == 0 ? DifferentScreen(now, was, Render.IsFullScreen, "is new") : null)
            : null);
    }

    /// <summary>
    /// A screen that stays up long enough to read in one replay but never appears in the other, or null. How long screens
    /// stay, and the ones that only flash by, depend on the computer and are not compared.
    /// </summary>
    private static string? DifferentScreen(SessionRecording from, SessionRecording other, Func<CellBuffer, bool> include, string what) {
        HashSet<string> seen = Render.Frames(other).Select(static item => Screen(item.Frame)).ToHashSet();
        foreach (RecordedFrame item in Render.Frames(from)) {
            if (item.Duration >= Readable && include(item.Frame) && !seen.Contains(Screen(item.Frame))) {
                return $"this screen, {item.Start / 1000.0:0.0} s in, {what}:\n{item.Frame.ToPlainText().TrimEnd()}";
            }
        }
        return null;
    }

    /// <summary>The text of a screen without dates, followed by its colors and styles.</summary>
    private static string Screen(CellBuffer frame) => Styles(frame) + Date().Replace(string.Join("\n", Enumerable.Range(0, frame.Height).Select(y => Row(frame, y).TrimEnd())), "date");

    private static string? Difference(CellBuffer before, CellBuffer after) {
        if (before.Width != after.Width || before.Height != after.Height) {
            return $"the size changed from {before.Width}x{before.Height} to {after.Width}x{after.Height}";
        }
        for (int y = 0; y < before.Height; y++) {
            string was = Row(before, y);
            string now = Row(after, y);
            if (Date().Replace(was, "date") != Date().Replace(now, "date")) {
                return $"row {y + 1} changed\n  was {was.TrimEnd()}\n  now {now.TrimEnd()}";
            }
            for (int x = 0; x < before.Width; x++) {
                if (!before[x, y].Style.Equals(after[x, y].Style)) {
                    return $"the colors of row {y + 1} changed: {now.TrimEnd()}";
                }
            }
        }
        return null;
    }

    private static string Styles(CellBuffer frame) {
        var hash = new HashCode();
        for (int y = 0; y < frame.Height; y++) {
            for (int x = 0; x < frame.Width; x++) {
                hash.Add(frame[x, y].Style);
            }
        }
        return hash.ToHashCode().ToString(CultureInfo.InvariantCulture) + "\n";
    }

    private static string Row(CellBuffer frame, int y) {
        var text = new StringBuilder();
        for (int x = 0; x < frame.Width; x++) {
            if (!frame[x, y].IsContinuation) {
                text.Append(frame[x, y].Glyph);
            }
        }
        return text.ToString();
    }

    [GeneratedRegex(@"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?")]
    private static partial Regex Date();
}
