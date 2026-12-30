namespace PipeGuard.Core.Rules;

/// <summary>
/// PG002: "pull_request_target" must never check out pull-request head code.
/// pull_request_target runs in the base repository context with access to
/// secrets and a write-capable token. Checking out and then building or
/// running untrusted PR code in that context is the classic "pwn request"
/// vulnerability (CWE-829: inclusion of functionality from untrusted control
/// sphere).
/// Reference: GitHub Security Lab, "Preventing pwn requests".
/// </summary>
public sealed class PullRequestTargetRule : IRule
{
    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG002";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "pull_request_target checks out untrusted PR code";

    /// <summary>
    /// Flags workflows that trigger on pull_request_target and reference the
    /// pull request head (branch or SHA) in a checkout step.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per untrusted head reference, or none.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        if (!document.Contains("pull_request_target"))
        {
            yield break; // Rule only applies to this trigger.
        }

        // Any reference to the PR head inside this privileged workflow is
        // suspicious; in the MVP we flag the reference itself and explain why.
        foreach (int lineNumber in FindHeadReferences(document))
        {
            yield return CreateFinding(document, lineNumber);
        }
    }

    /// <summary>
    /// Finds lines that reference the pull request head ref or SHA.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>1-based line numbers referencing the PR head.</returns>
    private static IEnumerable<int> FindHeadReferences(WorkflowDocument document)
    {
        // Both spellings appear in real workflows: the event payload path and
        // the shorter github.head_ref context.
        string[] headMarkers =
        {
            "github.event.pull_request.head",
            "github.head_ref"
        };

        foreach (string marker in headMarkers)
        {
            foreach (int lineNumber in document.FindLines(marker))
            {
                yield return lineNumber;
            }
        }
    }

    /// <summary>
    /// Builds the finding reported for one untrusted head reference.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the head reference.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.Critical,
            document.FilePath,
            lineNumber,
            "This workflow runs on pull_request_target (base-repo context, secrets available) but references the pull request head; checking out and running that code lets a fork PR execute arbitrary code with your secrets.",
            "Do not check out PR head code under pull_request_target. Use the pull_request trigger for untrusted code, or split the workflow: an unprivileged pull_request workflow that uploads artifacts, and a privileged workflow_run workflow that never executes them.");
    }
}
