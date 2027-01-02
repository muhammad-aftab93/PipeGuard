using System.Text.RegularExpressions;
using static PipeGuard.Core.WorkflowStructure;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG005: secrets must not be printed to the job log or embedded in URLs.
/// GitHub masks secret values in logs only on a best-effort basis (encoding
/// the value defeats it), and URLs containing secrets leak through process
/// listings, proxy and server logs, and stored git remotes. Secrets piped or
/// redirected elsewhere (for example written to a key file) are not printing
/// and are not flagged. Passing a secret as a command-line argument is out of
/// scope for the MVP.
/// Reference: GitHub Docs, "Security hardening for GitHub Actions" (secrets);
/// CWE-532: insertion of sensitive information into a log file; CWE-598: use
/// of GET request method with sensitive query strings.
/// </summary>
public sealed partial class SecretExposureRule : IRule
{
    /// <summary>How far before an expression to look for a URL prefix, bounding work on long lines.</summary>
    private const int UrlLookBehind = 512;

    /// <summary>Commands that write their arguments to the job log.</summary>
    private static readonly string[] PrintCommands = { "echo", "printf", "Write-Host", "Write-Output" };

    /// <summary>Characters that send output somewhere other than the log.</summary>
    private static readonly char[] RedirectCharacters = { '>', '|' };

    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG005";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Secret printed or embedded in a URL";

    /// <summary>
    /// Matches a reference to the secrets context inside an expression body:
    /// "secrets.NAME", "secrets['NAME']", or "toJSON(secrets)".
    /// </summary>
    /// <returns>The compiled regular expression for secret references.</returns>
    [GeneratedRegex(@"(?<![\w.\-])(?:secrets\s*[.\[]|toJSON\(\s*secrets\s*\))", RegexOptions.IgnoreCase)]
    private static partial Regex SecretReferenceRegex();

    /// <summary>
    /// Inspects every script line for printed or URL-embedded secrets.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>At most one finding per script line.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        foreach (ScriptLine script in FindRunScriptLines(document))
        {
            Finding? finding = Inspect(document, script);
            if (finding != null)
            {
                yield return finding;
            }
        }
    }

    /// <summary>
    /// Checks one script line for a secret that is embedded in a URL or printed.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="script">The script line to inspect.</param>
    /// <returns>A finding, or null when the line is clean.</returns>
    private Finding? Inspect(WorkflowDocument document, ScriptLine script)
    {
        string text = script.Text;

        // Computed once per line so lines with many expressions stay linear.
        int firstPrintCommand = FindFirstPrintCommand(text);
        int lastRedirect = text.LastIndexOfAny(RedirectCharacters);

        foreach (Expression expression in FindExpressions(text))
        {
            if (!SecretReferenceRegex().IsMatch(expression.Body))
            {
                continue;
            }

            if (IsEmbeddedInUrl(text, expression.Start))
            {
                return CreateUrlFinding(document, script.LineNumber);
            }

            bool isPrinted = firstPrintCommand >= 0 && firstPrintCommand < expression.Start;
            // Output redirected or piped after the secret no longer goes to the log.
            bool isRedirected = lastRedirect >= expression.Start + expression.Length;
            if (isPrinted && !isRedirected)
            {
                return CreatePrintFinding(document, script.LineNumber);
            }
        }

        return null;
    }

    /// <summary>
    /// Finds the earliest log-printing command on a line.
    /// </summary>
    /// <param name="text">Script line text.</param>
    /// <returns>The 0-based index of the earliest command, or -1 when there is none.</returns>
    private static int FindFirstPrintCommand(string text)
    {
        int earliest = -1;
        foreach (string command in PrintCommands)
        {
            int index = IndexOfWord(text, command);
            if (index >= 0 && (earliest < 0 || index < earliest))
            {
                earliest = index;
            }
        }

        return earliest;
    }

    /// <summary>
    /// Determines whether an expression sits inside a URL, either in the
    /// authority ("https://user:EXPR@host") or in a query parameter ("?key=EXPR").
    /// </summary>
    /// <param name="text">Script line text.</param>
    /// <param name="expressionStart">0-based index of the expression's opening "${{".</param>
    /// <returns>True when the text directly before the expression looks like part of a URL.</returns>
    private static bool IsEmbeddedInUrl(string text, int expressionStart)
    {
        // Walk back to the start of the current shell word (bounded), so a URL
        // earlier in the line does not count for an unrelated expression.
        int floor = Math.Max(-1, expressionStart - UrlLookBehind);
        int index = expressionStart - 1;
        while (index > floor && !char.IsWhiteSpace(text[index]) && text[index] != '"' && text[index] != '\'')
        {
            index--;
        }

        ReadOnlySpan<char> prefix = text.AsSpan(index + 1, expressionStart - index - 1);
        return prefix.IndexOf("://", StringComparison.Ordinal) >= 0
            || (prefix.IndexOfAny('?', '&') >= 0 && prefix.Contains('='));
    }

    /// <summary>
    /// Builds the finding for a secret written to the log.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the script.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreatePrintFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.High,
            document.FilePath,
            lineNumber,
            "A secret is written to the job log; GitHub's log masking is best-effort and can be bypassed (for example by encoding the value), and logs of public repositories are world-readable.",
            "Do not print secrets. If a command needs one, map it to an environment variable (env: TOKEN: ${{ secrets.TOKEN }}) and use \"$TOKEN\" without echoing it.");
    }

    /// <summary>
    /// Builds the finding for a secret embedded in a URL.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the script.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateUrlFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.High,
            document.FilePath,
            lineNumber,
            "A secret is embedded in a URL; URLs end up in process listings, proxy and server logs, and stored git remotes.",
            "Send the secret in an Authorization header (curl -H \"Authorization: Bearer $TOKEN\") with the value supplied through env:, or use a git credential helper instead of putting it in the URL.");
    }
}
