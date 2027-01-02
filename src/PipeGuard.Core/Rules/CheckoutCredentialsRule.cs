using System.Text.RegularExpressions;
using static PipeGuard.Core.WorkflowStructure;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG007: actions/checkout should not persist the GITHUB_TOKEN.
/// By default checkout writes the token into .git/config, where every later
/// step, third-party action, and any uploaded artifact containing the
/// workspace can read it. Flags checkout steps that do not set
/// "persist-credentials: false", except in jobs that run "git push" and so
/// plausibly need the credential. Whether a push is needed is a heuristic:
/// only a "git push" in a run script of the same job is recognised.
/// Reference: GitHub Docs, "Security hardening for GitHub Actions"; CWE-522:
/// insufficiently protected credentials.
/// </summary>
public sealed partial class CheckoutCredentialsRule : IRule
{
    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG007";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Checkout persists credentials";

    /// <summary>
    /// Matches a "uses: actions/checkout@..." line.
    /// </summary>
    /// <returns>The compiled regular expression for checkout steps.</returns>
    [GeneratedRegex(@"^\s*(?:-\s+)?uses:\s*['""]?actions/checkout@", RegexOptions.IgnoreCase)]
    private static partial Regex CheckoutUsesRegex();

    /// <summary>
    /// Matches "persist-credentials: false", quoted or not.
    /// </summary>
    /// <returns>The compiled regular expression for the safe setting.</returns>
    [GeneratedRegex(@"^\s*persist-credentials:\s*['""]?false\b", RegexOptions.IgnoreCase)]
    private static partial Regex PersistCredentialsFalseRegex();

    /// <summary>
    /// Matches a "git push" command inside a script line.
    /// </summary>
    /// <returns>The compiled regular expression for git push.</returns>
    [GeneratedRegex(@"\bgit\s+push\b")]
    private static partial Regex GitPushRegex();

    /// <summary>
    /// Checks every checkout step of every job.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per checkout step that keeps credentials without an apparent need.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        List<int>? pushLines = null; // Built lazily: most workflows have no unsafe checkout.

        foreach (JobBlock job in FindJobs(document))
        {
            foreach (StepBlock step in FindSteps(document, job))
            {
                int checkoutLine = FindCheckoutLine(document, step);
                if (checkoutLine == 0 || DisablesPersistence(document, step))
                {
                    continue;
                }

                pushLines ??= FindGitPushLines(document);
                if (JobContainsLine(pushLines, job))
                {
                    continue; // The job pushes with git, so the credential is plausibly needed.
                }

                yield return CreateFinding(document, checkoutLine);
            }
        }
    }

    /// <summary>
    /// Finds the "uses: actions/checkout" line inside a step.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="step">The step to search.</param>
    /// <returns>The 1-based line of the checkout reference, or 0 when the step is not a checkout.</returns>
    private static int FindCheckoutLine(WorkflowDocument document, StepBlock step)
    {
        for (int line = step.StartLine; line <= step.EndLine; line++)
        {
            if (CheckoutUsesRegex().IsMatch(document.Lines[line - 1]))
            {
                return line;
            }
        }

        return 0;
    }

    /// <summary>
    /// Determines whether a step sets "persist-credentials: false" itself.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="step">The step to search; other steps' settings do not count.</param>
    /// <returns>True when the setting is present within the step.</returns>
    private static bool DisablesPersistence(WorkflowDocument document, StepBlock step)
    {
        for (int line = step.StartLine; line <= step.EndLine; line++)
        {
            if (PersistCredentialsFalseRegex().IsMatch(document.Lines[line - 1]))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Collects the line numbers of all "git push" commands in run scripts.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <returns>Ascending 1-based line numbers.</returns>
    private static List<int> FindGitPushLines(WorkflowDocument document)
    {
        return FindRunScriptLines(document)
            .Where(script => GitPushRegex().IsMatch(script.Text))
            .Select(script => script.LineNumber)
            .ToList();
    }

    /// <summary>
    /// Determines whether any of the given lines falls inside a job.
    /// </summary>
    /// <param name="sortedLines">Ascending line numbers.</param>
    /// <param name="job">The job whose range is tested.</param>
    /// <returns>True when a listed line lies between the job's first and last line.</returns>
    private static bool JobContainsLine(List<int> sortedLines, JobBlock job)
    {
        // Binary search keeps the check O(log n) per job, so many jobs stay cheap.
        int index = sortedLines.BinarySearch(job.StartLine);
        if (index < 0)
        {
            index = ~index;
        }

        return index < sortedLines.Count && sortedLines[index] <= job.EndLine;
    }

    /// <summary>
    /// Builds the finding reported for one checkout step.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the checkout reference.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.Medium,
            document.FilePath,
            lineNumber,
            "actions/checkout leaves the GITHUB_TOKEN in .git/config (persist-credentials defaults to true), so later steps, third-party actions, or an uploaded workspace artifact can read it.",
            "Add 'with: persist-credentials: false' to this checkout step. Keep the default only in a job that pushes with git.");
    }
}
