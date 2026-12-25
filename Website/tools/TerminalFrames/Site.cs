using System.Text.Encodings.Web;
using System.Text.Json;
using ConsoleMonster.Export;

namespace TerminalFrames;

/// <summary>One terminal example: the command that is run and the words around it.</summary>
internal sealed class Scene {
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Text { get; set; } = string.Empty;
    /// <summary>Arguments of the CLI. The page shows this text and the recording runs it, so they cannot differ.</summary>
    public string? Cli { get; set; }
    public string? PowerShell { get; set; }
    /// <summary>Shown on the home page too.</summary>
    public bool Home { get; set; }
    /// <summary>Runs the PowerShell text with the released DnsClientX module; shown on the DnsClientX page.</summary>
    public bool DnsClientX { get; set; }
    /// <summary>Keys pressed one after another, "type:" and text, or "wait:" and text the screen shows first; the scene is then a replay.</summary>
    public string[]? Keys { get; set; }
    /// <summary>Milliseconds before each key.</summary>
    public int KeyDelay { get; set; } = 1500;
    /// <summary>Milliseconds each DNS answer takes, for scenes about progress; the scene is then a replay.</summary>
    public int Delay { get; set; }

    /// <summary>Rows of the narrow terminal when a replay ends with more than fits the usual one.</summary>
    public int? NarrowRows { get; set; }

    internal bool IsReplay => Keys != null || Delay > 0;

    /// <summary>Replays play in a dark window on both site themes; printed output has a recording for each.</summary>
    internal string[] Themes => IsReplay ? new[] { "dark" } : new[] { "dark", "light" };
}

/// <summary>A terminal size the scenes are recorded at. The views lay themselves out for each.</summary>
internal sealed record Shape(string Name, int Columns, int Rows, double FontSize);

/// <summary>The website folder: scenes, example data, recordings and what is rendered from them.</summary>
internal sealed class Site {
    internal static readonly Shape[] Shapes = { new("wide", 120, 40, 14), new("narrow", 54, 34, 10) };

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        WriteIndented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    internal Site(string root) {
        Root = Path.GetFullPath(root);
        Scenes = JsonSerializer.Deserialize<SceneFile>(File.ReadAllText(Path.Combine(Captures, "scenes.json")), Json)!.Scenes;
    }

    internal string Root { get; }
    internal List<Scene> Scenes { get; }
    internal string Recordings => Path.Combine(Captures, "recordings");
    internal string Inputs => Path.Combine(Captures, "inputs");
    private string Captures => Path.Combine(Root, "captures");

    internal static Shape[] ShapesOf(Scene scene) => Array.ConvertAll(Shapes, shape => shape.Name == "narrow" && scene.NarrowRows is { } rows ? shape with { Rows = rows } : shape);

    internal static string Name(Scene scene, Shape shape, string theme) => $"{scene.Id}-{shape.Name}-{theme}";

    internal static ExportTheme Theme(string theme) => theme == "light" ? ExportTheme.Light : ExportTheme.Dark;

    private sealed class SceneFile {
        public List<Scene> Scenes { get; set; } = new();
    }
}
