using ConsoleMonster;
using ConsoleMonster.Capabilities;
using ConsoleMonster.Output;

namespace DomainDetective.CLI.Tests;

/// <summary>Captures what a command writes, keeping results and messages apart.</summary>
internal sealed class ConsoleCapture : IDisposable {
    private readonly TextWriter _previousOut = Console.Out;
    private readonly TextWriter _previousError = Console.Error;
    private readonly StringWriter _results = new();
    private readonly StringWriter _messages = new();
    private readonly IDisposable _target;

    internal ConsoleCapture(int width = 160) {
        Console.SetOut(_results);
        Console.SetError(_messages);
        _target = Terminal.Use(new WriterTarget(_results, width, GlyphTier.Full));
    }

    /// <summary>Everything written to standard output.</summary>
    internal string Results => _results.ToString();

    /// <summary>Everything written to standard error.</summary>
    internal string Messages => _messages.ToString();

    public void Dispose() {
        _target.Dispose();
        Console.SetOut(_previousOut);
        Console.SetError(_previousError);
    }
}
