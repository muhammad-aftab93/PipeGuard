using System.Text.RegularExpressions;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG004: the GITHUB_TOKEN should get the least privilege each job needs.
/// Flags "permissions: write-all", write scopes granted at workflow level
/// (inherited by every job), and workflows that set no permissions at all
/// (the token then falls back to the repository default, which may be
/// read/write). "id-token" is left to PG008. Job-level write scopes are the
/// recommended pattern and are not flagged.
/// Reference: GitHub Docs, "Security hardening for GitHub Actions" (least-privilege
/// GITHUB_TOKEN); CWE-250: execution with unnecessary privileges.
/// </summary>
public sealed partial class PermissionsRule : IRule
{
    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG004";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Missing or excessive permissions";

    /// <summary>
    /// Matches a permission scope set to "write", capturing the scope name.
    /// </summary>
    /// <returns>The compiled regular expression for "scope: write" lines.</returns>
    [GeneratedRegex(@"^\s*(?<scope>[a-z\-]+):\s*['""]?write\b", RegexOptions.IgnoreCase)]
    private static partial Regex WriteScopeRegex();

    /// <summary>
    /// Checks the workflow-level and job-level "permissions:" blocks.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>Findings for write-all, workflow-level write scopes, and missing permissions.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        int workflowPermissionsLine = WorkflowStructure.FindTopLevelKey(document, "permissions");
        IReadOnlyList<WorkflowStructure.JobBlock> jobs = WorkflowStructure.FindJobs(document);
        var jobPermissionLines = new List<int>();

        foreach (WorkflowStructure.JobBlock job in jobs)
        {
            jobPermissionLines.Add(
                WorkflowStructure.FindChildKey(document, job.StartLine, job.EndLine, "permissions"));
        }

        if (workflowPermissionsLine > 0)
        {
            foreach (Finding finding in EvaluateBlock(document, workflowPermissionsLine, isWorkflowLevel: true))
            {
                yield return finding;
            }
        }
        else if (jobs.Count > 0 && jobPermissionLines.Contains(0))
        {
            // One finding at "jobs:" is enough: a single workflow-level block fixes every job.
            yield return CreateMissingFinding(document, WorkflowStructure.FindTopLevelKey(document, "jobs"));
        }

        foreach (int line in jobPermissionLines.Where(line => line > 0))
        {
            foreach (Finding finding in EvaluateBlock(document, line, isWorkflowLevel: false))
            {
                yield return finding;
            }
        }
    }

    /// <summary>
    /// Evaluates one "permissions:" key, either inline ("write-all") or as a block of scopes.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="permissionsLine">1-based line of the "permissions:" key.</param>
    /// <param name="isWorkflowLevel">True when the block applies to every job.</param>
    /// <returns>Findings for this block.</returns>
    private IEnumerable<Finding> EvaluateBlock(WorkflowDocument document, int permissionsLine, bool isWorkflowLevel)
    {
        string line = WorkflowStructure.StripComment(document.Lines[permissionsLine - 1]);
        string value = line[(line.IndexOf(':') + 1)..].Trim();

        if (value.Equals("write-all", StringComparison.OrdinalIgnoreCase))
        {
            yield return CreateWriteAllFinding(document, permissionsLine);
            yield break;
        }

        // Job-level write scopes are the recommended least-privilege pattern, and
        // an inline value such as "read-all" has no scopes to inspect.
        if (!isWorkflowLevel || value.Length > 0)
        {
            yield break;
        }

        int blockEnd = WorkflowStructure.FindBlockEnd(document, permissionsLine);
        for (int i = permissionsLine; i < blockEnd; i++)
        {
            Match match = WriteScopeRegex().Match(document.Lines[i]);
            if (!match.Success)
            {
                continue;
            }

            string scope = match.Groups["scope"].Value;
            // id-token is the OIDC scope; PG008 owns it, so it is not reported twice.
            if (!scope.Equals("id-token", StringComparison.OrdinalIgnoreCase))
            {
                yield return CreateWorkflowWriteFinding(document, i + 1, scope);
            }
        }
    }

    /// <summary>
    /// Builds the finding for "permissions: write-all".
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the permissions key.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateWriteAllFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.High,
            document.FilePath,
            lineNumber,
            "'permissions: write-all' gives the GITHUB_TOKEN every write scope; any compromised step or action can push code, alter releases, or tamper with packages.",
            "Replace it with the minimum scopes, for example 'permissions: contents: read', and grant individual write scopes only on the job that needs them.");
    }

    /// <summary>
    /// Builds the finding for a write scope granted at workflow level.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the write scope.</param>
    /// <param name="scope">The scope name, for example "contents".</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateWorkflowWriteFinding(WorkflowDocument document, int lineNumber, string scope)
    {
        return new Finding(
            Id,
            Name,
            Severity.Medium,
            document.FilePath,
            lineNumber,
            $"Workflow-level '{scope}: write' is inherited by every job, including jobs that never need it.",
            $"Set 'permissions: contents: read' at workflow level and move '{scope}: write' to the single job that needs it.");
    }

    /// <summary>
    /// Builds the finding for a workflow that never restricts the token.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the "jobs:" key.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateMissingFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.Medium,
            document.FilePath,
            lineNumber,
            "No 'permissions:' block at workflow level or on every job; the GITHUB_TOKEN falls back to the repository or organisation default, which may be read/write.",
            "Add 'permissions: contents: read' at the top level of the workflow and grant extra scopes per job only where required.");
    }
}
