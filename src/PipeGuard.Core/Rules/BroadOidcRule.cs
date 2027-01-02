using System.Text.RegularExpressions;
using static PipeGuard.Core.WorkflowStructure;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG008: "id-token: write" should be limited to jobs bound to an environment.
/// With OIDC, any job holding this permission can request a cloud token. When
/// the permission is set at workflow level every job can, and when a job has
/// no "environment:" the cloud trust policy can only match repository or
/// branch claims rather than a protected environment with reviewers. The
/// cloud-side trust policy itself is not visible in the workflow, so the
/// "environment:" key is the only in-file signal of a restriction.
/// Reference: GitHub Docs, "Security hardening your deployments" (OpenID
/// Connect); CWE-250: execution with unnecessary privileges.
/// </summary>
public sealed partial class BroadOidcRule : IRule
{
    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG008";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Broad OIDC token permission";

    /// <summary>
    /// Matches "id-token: write", quoted or not.
    /// </summary>
    /// <returns>The compiled regular expression for the OIDC permission.</returns>
    [GeneratedRegex(@"^\s*id-token:\s*['""]?write\b", RegexOptions.IgnoreCase)]
    private static partial Regex IdTokenWriteRegex();

    /// <summary>
    /// Flags every "id-token: write" that is set at workflow level or sits in a
    /// job without an "environment:" key.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per unrestricted OIDC permission.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        IReadOnlyList<JobBlock> jobs = FindJobs(document);
        int jobIndex = 0;
        int cachedJobIndex = -1;
        bool cachedHasEnvironment = false;

        for (int i = 0; i < document.Lines.Length; i++)
        {
            if (!IdTokenWriteRegex().IsMatch(document.Lines[i]))
            {
                continue;
            }

            int lineNumber = i + 1;
            // Lines and jobs are both in file order, so one forward pointer finds
            // the enclosing job without rescanning the job list for every match.
            while (jobIndex < jobs.Count && jobs[jobIndex].EndLine < lineNumber)
            {
                jobIndex++;
            }

            bool isInsideJob = jobIndex < jobs.Count && jobs[jobIndex].StartLine <= lineNumber;
            if (!isInsideJob)
            {
                yield return CreateWorkflowLevelFinding(document, lineNumber);
                continue;
            }

            // Look the environment up once per job, not once per matching line.
            if (cachedJobIndex != jobIndex)
            {
                JobBlock job = jobs[jobIndex];
                cachedHasEnvironment = FindChildKey(document, job.StartLine, job.EndLine, "environment") > 0;
                cachedJobIndex = jobIndex;
            }

            if (!cachedHasEnvironment)
            {
                yield return CreateJobFinding(document, lineNumber, jobs[jobIndex].Name);
            }
        }
    }

    /// <summary>
    /// Builds the finding for an OIDC permission granted to every job.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the permission.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateWorkflowLevelFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.Medium,
            document.FilePath,
            lineNumber,
            "Workflow-level 'id-token: write' lets every job, including ones that run untrusted or third-party code, request a cloud OIDC token.",
            "Remove it from the workflow level and set 'id-token: write' only on the deploy job, with 'environment: <name>' on that job.");
    }

    /// <summary>
    /// Builds the finding for an OIDC permission on a job without an environment.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the permission.</param>
    /// <param name="jobName">The job ID, shown in the message.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateJobFinding(WorkflowDocument document, int lineNumber, string jobName)
    {
        return new Finding(
            Id,
            Name,
            Severity.Medium,
            document.FilePath,
            lineNumber,
            $"Job '{jobName}' can request a cloud OIDC token ('id-token: write') but is not bound to a deployment environment, so the cloud trust policy cannot require a protected environment and may accept any workflow run on any branch.",
            "Add 'environment: <name>' to the job (with required reviewers or branch restrictions) and limit the cloud role's trust policy to that environment's subject claim, for example 'repo:ORG/REPO:environment:<name>'.");
    }
}
