using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Helpers;

/// <summary>One SMTP reply. A server may spread it over several lines, as in <c>220-first</c> and <c>220 last</c> (RFC 5321 section 4.2.1).</summary>
internal sealed class SmtpReply {
    private const int MaxLines = 200;

    private SmtpReply(IReadOnlyList<string> lines) => Lines = lines;

    /// <summary>The lines as received.</summary>
    internal IReadOnlyList<string> Lines { get; }

    /// <summary>The last line, which carries the code that counts.</summary>
    internal string Last => Lines[Lines.Count - 1];

    /// <summary>The code and the text of every line, as one line.</summary>
    internal string Text => Lines.Count == 1 ? Lines[0]
        : string.Join(" ", new[] { Code(Lines[0]) }.Concat(Lines.Select(TextOf)).Where(static part => part.Length > 0));

    /// <summary>The text after the code and its separator. A line may consist of the code alone.</summary>
    internal static string TextOf(string line) => line.Length > 4 ? line.Substring(4).Trim() : string.Empty;

    /// <summary>Reads a whole reply, or returns null when the server closed the connection.</summary>
    /// <exception cref="IOException">The reply does not end. What follows could be mistaken for the answer to the next command.</exception>
    internal static async Task<SmtpReply?> ReadAsync(StreamReader reader, CancellationToken cancellationToken, Action? firstLineReceived = null) {
        var lines = new List<string>();
        string? line;
        do {
            line = await reader.ReadLineAsync().WaitWithCancellation(cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (line == null) break;
            if (lines.Count == 0) firstLineReceived?.Invoke();
            if (lines.Count == MaxLines) throw new IOException($"The server sent a reply of more than {MaxLines} lines.");
            if (lines.Count > 0 && !line.StartsWith(Code(lines[0]), StringComparison.Ordinal)) break;
            lines.Add(line);
        } while (line.Length > 3 && line[3] == '-');
        return lines.Count == 0 ? null : new SmtpReply(lines);
    }

    private static string Code(string line) => line.Length >= 3 ? line.Substring(0, 3) : line;
}
