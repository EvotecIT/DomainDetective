using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ConsoleMonster.Canvas;
using ConsoleMonster.Export;
using ConsoleMonster.Sessions;

namespace TerminalFrames;

/// <summary>Writes the site's pictures, replays and page data from the committed recordings. The same recordings always give the same files.</summary>
internal static partial class Render {
    internal static void Run(Site site) {
        string output = Path.Combine(site.Root, "static", "terminal");
        if (Directory.Exists(output)) {
            Directory.Delete(output, recursive: true);
        }
        Directory.CreateDirectory(output);
        // ConsoleMonster's own player, as shipped in the package the CLI uses.
        File.WriteAllText(Path.Combine(output, "player.js"), Clean(ConsoleExporter.PlayerScript));
        File.WriteAllText(Path.Combine(output, "player.css"), Clean(ConsoleExporter.PlayerStyles));

        var scenes = new List<object>();
        foreach (Scene scene in site.Scenes) {
            var shapes = new Dictionary<string, object>();
            foreach (Shape shape in Site.ShapesOf(scene)) {
                foreach (string theme in scene.Themes) {
                    SessionRecording recording = SessionRecording.Read(Path.Combine(site.Recordings, Site.Name(scene, shape, theme) + ".cast"));
                    shapes[$"{shape.Name}_{theme}"] = Write(output, scene, shape, theme, recording, Path.Combine(site.Recordings, Site.Name(scene, shape, theme) + ".cast"));
                }
            }
            // The wide dark recording also gives the text version, which screen readers and search get instead of the picture.
            SessionRecording source = SessionRecording.Read(Path.Combine(site.Recordings, Site.Name(scene, Site.Shapes[0], "dark") + ".cast"));
            scenes.Add(new {
                id = scene.Id, title = scene.Title, text = scene.Text,
                cli = scene.Cli == null ? null : "domaindetective " + scene.Cli, powershell = scene.PowerShell,
                home = scene.Home, dnsclientx = scene.DnsClientX, replay = scene.IsReplay, themes = scene.Themes,
                frames = shapes, plain = string.Join("\n", Trim(Picture(scene, source)).ToText().Split('\n').Select(static line => line.TrimEnd())).Trim('\n')
            });
        }
        File.WriteAllText(Path.Combine(site.Root, "data", "terminal.json"), JsonSerializer.Serialize(new { scenes }, Site.Json) + "\n");
        Console.WriteLine($"Rendered {site.Scenes.Count} scenes.");
    }

    private static object Write(string output, Scene scene, Shape shape, string theme, SessionRecording recording, string path) {
        string name = Site.Name(scene, shape, theme);
        CellBuffer frame = Trim(Picture(scene, recording));
        // The page has its own window bar and describes the picture, so the picture is only the screen.
        var options = new ExportOptions { Width = frame.Width, Theme = Site.Theme(theme), Title = scene.Title, FontSize = 14, Padding = 14 };
        File.WriteAllText(Path.Combine(output, name + ".svg"), Clean(frame.ToSvg(options)));
        ExportFrameSize size = ConsoleExporter.MeasureFrame(frame.Width, frame.Height, options);
        if (!scene.IsReplay) {
            return new { image = $"/terminal/{name}.svg", width = Math.Ceiling(size.Width), height = Math.Ceiling(size.Height) };
        }
        File.WriteAllText(Path.Combine(output, name + ".json"), Clean(UntilClose(path).ToPlayerData(new RecordingExportOptions {
            Width = shape.Columns, Height = shape.Rows, Theme = Site.Theme(theme), Title = scene.Title, FontSize = shape.FontSize, Pace = RecordingPace.Source, FramesPerSecond = 12
        })));
        return new { image = $"/terminal/{name}.svg", width = Math.Ceiling(size.Width), height = Math.Ceiling(size.Height), replay = $"/terminal/{name}.json" };
    }

    /// <summary>The picture of a scene: what was printed, or for a full-screen program its last screen before it closed.</summary>
    internal static CellBuffer Picture(Scene scene, SessionRecording recording) {
        if (scene.Keys == null) {
            return recording.Transcript();
        }
        return Frames(recording).Select(static item => item.Frame).Last(IsFullScreen);
    }

    /// <summary>A full-screen program clears its screen when it closes. The replay stops just before that, on the last thing it showed.</summary>
    private static SessionRecording UntilClose(string path) {
        string cast = File.ReadAllText(path);
        int close = cast.LastIndexOf("\\u001b[?1049l", StringComparison.Ordinal);
        return SessionRecording.Read(new StringReader(close < 0 ? cast : cast[..close] + "\"]\n"));
    }

    /// <summary>Whether a program fills the terminal, unlike the progress it prints before it opens.</summary>
    internal static bool IsFullScreen(CellBuffer frame) => ConsoleExporter.MeasureContentRows(frame) > frame.Height / 2;

    /// <summary>Every screen of a recording with the time it was drawn.</summary>
    internal static List<RecordedFrame> Frames(SessionRecording recording) =>
        recording.CaptureFrames(new RecordingExportOptions { Width = recording.Width, Height = recording.Height, Pace = RecordingPace.Source });

    private static CellBuffer Trim(CellBuffer frame) {
        int rows = Math.Max(1, ConsoleExporter.MeasureContentRows(frame));
        var trimmed = new CellBuffer(frame.Width, rows);
        trimmed.Blit(frame, 0, 0, frame.Width, rows, 0, 0);
        return trimmed;
    }

    private static string Clean(string text) => TrailingSpace().Replace(text.Replace("\r\n", "\n"), string.Empty).TrimEnd() + "\n";

    [GeneratedRegex(@"[ \t]+(?=\n)")]
    private static partial Regex TrailingSpace();
}
