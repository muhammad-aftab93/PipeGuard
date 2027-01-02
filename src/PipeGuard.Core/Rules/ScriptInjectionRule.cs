using System.Text.RegularExpressions;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG003: untrusted event data must not be interpolated into "run:" scripts.
/// Expressions such as ${{ github.event.issue.title }} are substituted into
/// the shell script before it runs, so a crafted issue title or branch name
/// can break out of the intended command (CWE-78: OS command injection).
/// Reference: GitHub Docs, "Security hardening for GitHub Actions" (script
/// injection section).
/// </summary>
public sealed partial class ScriptInjectionRule : IRule
{
    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG003";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Script injection via untrusted event data";

    /// <summary>
    /// Contexts whose values an outside contributor can control.
    /// </summary>
    private static readonly string[] UntrustedContexts =
    {
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.review_comment.body",
        "github.event.pages",
        "github.event.commits",
        "github.event.head_commit.message",
        "github.event.head_commit.author.email",
        "github.event.head_commit.author.name",
        "github.head_ref"
    };

    /// <summary>
    /// Matches a "run:" key, capturing whether it opens a block scalar ("|" or ">").
    /// The optional "- " prefix is written as (?:-\s*) so it never overlaps the
    /// leading \s*; adjacent overlapping quantifiers backtrack quadratically on
    /// long whitespace runs in untrusted files.
    /// </summary>
    /// <returns>The compiled regular expression for "run:" lines.</returns>
    [GeneratedRegex(@"^(\s*)(?:-\s*)?run:\s*([|>])?", RegexOptions.IgnoreCase)]
    private static partial Regex RunLineRegex();

    /// <summary>
    /// Scans inline "run:" commands and multi-line run blocks for untrusted
    /// context interpolation.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per line that interpolates untrusted data.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        bool insideRunBlock = false;
        int runBlockIndent = 0;

        for (int i = 0; i < document.Lines.Length; i++)
        {
            string line = document.Lines[i];
            Match runMatch = RunLineRegex().Match(line);

            if (runMatch.Success)
            {
                // A block scalar ("run: |") means following indented lines
                // are shell script too; remember the indentation level.
                insideRunBlock = runMatch.Groups[2].Success;
                runBlockIndent = runMatch.Groups[1].Length;

                if (ContainsUntrustedInterpolation(line))
                {
                    yield return CreateFinding(document, i + 1);
                }

                continue;
            }

            if (insideRunBlock)
            {
                if (IsBlockEnded(line, runBlockIndent))
                {
                    insideRunBlock = false;
                }
                else if (ContainsUntrustedInterpolation(line))
                {
                    yield return CreateFinding(document, i + 1);
                }
            }
        }
    }

    /// <summary>
    /// Determines whether a line interpolates an untrusted context with ${{ }}.
    /// </summary>
    /// <param name="line">One workflow line.</param>
    /// <returns>True when an untrusted context appears inside an expression.</returns>
    private static bool ContainsUntrustedInterpolation(string line)
    {
        // Only ${{ }} expressions are substituted before the shell runs;
        // plain text mentioning the context name is harmless.
        if (!line.Contains("${{", StringComparison.Ordinal))
        {
            return false;
        }

        return UntrustedContexts.Any(context =>
            line.Contains(context, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Determines whether a line ends a multi-line run block: a non-empty line
    /// indented at or below the "run:" key level belongs to the YAML again.
    /// </summary>
    /// <param name="line">The line after the run block started.</param>
    /// <param name="runBlockIndent">Indentation of the "run:" key.</param>
    /// <returns>True when the block has ended.</returns>
    private static bool IsBlockEnded(string line, int runBlockIndent)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return false; // Blank lines can appear inside a block scalar.
        }

        int indent = line.Length - line.TrimStart().Length;
        return indent <= runBlockIndent;
    }

    /// <summary>
    /// Builds the finding reported for one injection-prone line.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the interpolation.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.High,
            document.FilePath,
            lineNumber,
            "Untrusted event data is interpolated directly into a run: script; a crafted title, comment, or branch name can inject shell commands.",
            "Pass the value through an environment variable instead: env: TITLE: ${{ github.event.issue.title }}, then use \"$TITLE\" in the script so the shell never parses it as code.");
    }
}
