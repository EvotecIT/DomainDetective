namespace DomainDetective.CLI;

/// <summary>A command line that parsed but asks for something the command cannot do; reported without a stack trace, exit code 2.</summary>
internal sealed class CliUsageException : Exception {
    public CliUsageException(string message) : base(message) {
    }
}
