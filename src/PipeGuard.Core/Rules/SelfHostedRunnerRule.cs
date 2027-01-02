using static PipeGuard.Core.WorkflowStructure;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG009: self-hosted runners must not run workflows that outside
/// contributors can trigger. In a public repository anyone can open a pull
/// request, comment, or file an issue; code that runs on a persistent
/// self-hosted machine can persist there and reach the internal network.
/// Repository visibility is not visible in the workflow file, so this rule
/// uses a heuristic: a "self-hosted" label combined with a pull request,
/// issue, or comment trigger. Private repositories can therefore produce
/// false positives.
/// Reference: GitHub Docs, "Security hardening for GitHub Actions" (hardening
/// for self-hosted runners).
/// </summary>
public sealed class SelfHostedRunnerRule : IRule
{
    /// <summary>Triggers that outside contributors can fire in a public repository.</summary>
    private static readonly HashSet<string> ExposedTriggers = new(StringComparer.OrdinalIgnoreCase)
    {
        "pull_request",
        "pull_request_target",
        "pull_request_review",
        "pull_request_review_comment",
        "issue_comment",
        "issues"
    };

    /// <summary>Spellings of the top-level trigger key ("on" is sometimes quoted).</summary>
    private static readonly string[] TriggerKeys = { "on", "\"on\"", "'on'" };

    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG009";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Self-hosted runner exposed to outside contributions";

    /// <summary>
    /// Reports each job that selects a self-hosted runner in a workflow with an exposed trigger.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per self-hosted job, reported at its "runs-on:" line.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        string? trigger = FindExposedTrigger(document);
        if (trigger == null)
        {
            yield break; // Rule only applies to workflows outsiders can trigger.
        }

        foreach (JobBlock job in FindJobs(document))
        {
            int runsOnLine = FindChildKey(document, job.StartLine, job.EndLine, "runs-on");
            if (runsOnLine == 0)
            {
                continue;
            }

            int runsOnEnd = FindBlockEnd(document, runsOnLine);
            if (ContainsSelfHostedLabel(document, runsOnLine, runsOnEnd))
            {
                yield return CreateFinding(document, runsOnLine, job.Name, trigger);
            }
        }
    }

    /// <summary>
    /// Finds the first exposed trigger named in the workflow's "on:" block.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>The trigger name, or null when there is none or no "on:" key.</returns>
    private static string? FindExposedTrigger(WorkflowDocument document)
    {
        foreach (string key in TriggerKeys)
        {
            int line = FindTopLevelKey(document, key);
            if (line == 0)
            {
                continue;
            }

            int end = FindBlockEnd(document, line);
            for (int i = line - 1; i < end; i++)
            {
                if (IsBlankOrComment(document.Lines[i]))
                {
                    continue;
                }

                // Comments are stripped so a mention such as "# not pull_request" does not count.
                foreach (string word in EnumerateWords(StripComment(document.Lines[i])))
                {
                    if (ExposedTriggers.Contains(word))
                    {
                        return word;
                    }
                }
            }

            return null;
        }

        return null;
    }

    /// <summary>
    /// Checks a "runs-on:" block (scalar, flow list, block list, or group/labels mapping) for the self-hosted label.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="startLine">1-based line of the "runs-on:" key.</param>
    /// <param name="endLine">1-based last line of the "runs-on:" block.</param>
    /// <returns>True when the word "self-hosted" appears in the block.</returns>
    private static bool ContainsSelfHostedLabel(WorkflowDocument document, int startLine, int endLine)
    {
        for (int i = startLine - 1; i < endLine; i++)
        {
            foreach (string word in EnumerateWords(StripComment(document.Lines[i])))
            {
                if (word.Equals("self-hosted", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Builds the finding reported for one self-hosted job.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the "runs-on:" key.</param>
    /// <param name="jobName">The job ID, shown in the message.</param>
    /// <param name="trigger">The exposed trigger that makes the job reachable by outsiders.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateFinding(WorkflowDocument document, int lineNumber, string jobName, string trigger)
    {
        return new Finding(
            Id,
            Name,
            Severity.High,
            document.FilePath,
            lineNumber,
            $"Job '{jobName}' runs on a self-hosted runner in a workflow triggered by '{trigger}'; in a public repository any user can run code on that persistent machine and reach your network.",
            "Use GitHub-hosted runners for workflows that run outside contributions. If self-hosted is required, use ephemeral just-in-time runners in an isolated network, restrict them to private repositories, and require approval for workflows from outside collaborators.");
    }
}
