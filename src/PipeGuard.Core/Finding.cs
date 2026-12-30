namespace PipeGuard.Core;

/// <summary>
/// One security weakness detected in a workflow file.
/// </summary>
/// <param name="RuleId">Stable rule identifier, for example "PG001".</param>
/// <param name="RuleName">Human-readable rule name.</param>
/// <param name="Severity">How serious the weakness is.</param>
/// <param name="FilePath">Path of the scanned workflow file.</param>
/// <param name="LineNumber">1-based line number where the weakness occurs.</param>
/// <param name="Message">What is wrong, in plain language.</param>
/// <param name="Fix">Concrete change that removes the weakness.</param>
public sealed record Finding(
    string RuleId,
    string RuleName,
    Severity Severity,
    string FilePath,
    int LineNumber,
    string Message,
    string Fix)
{
    /// <summary>
    /// Formats the finding as a single human-readable line for console output.
    /// </summary>
    /// <returns>A line such as "PG001 [High] ci.yml:12 - message".</returns>
    public string ToDisplayLine()
    {
        // Keep the format stable: tests and CI logs may parse it.
        return $"{RuleId} [{Severity}] {FilePath}:{LineNumber} - {Message}";
    }
}
