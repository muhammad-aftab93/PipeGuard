using System.Text.RegularExpressions;
using static PipeGuard.Core.WorkflowStructure;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG010: container images must not use a floating tag.
/// Images referenced by "docker://" actions, job "container:" and service
/// "image:" entries that use ":latest" or no tag can change between runs,
/// silently altering the code that runs with the job's secrets. This is the
/// same supply-chain risk as PG001 (which deliberately skips docker://
/// references). Only floating tags are flagged; an explicit version tag is
/// accepted, and digest pinning ("@sha256:...") is the stronger option the
/// fix recommends but the rule does not require.
/// Reference: GitHub Docs, "Security hardening for GitHub Actions" (pin
/// third-party code); CWE-829: inclusion of functionality from untrusted
/// control sphere.
/// </summary>
public sealed partial class UnpinnedContainerRule : IRule
{
    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG010";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Unpinned container image";

    /// <summary>
    /// Matches "uses: docker://IMAGE", capturing the image reference.
    /// </summary>
    /// <returns>The compiled regular expression for docker:// actions.</returns>
    [GeneratedRegex(@"^\s*(?:-\s+)?uses:\s*['""]?docker://(?<ref>[^\s'""#]+)", RegexOptions.IgnoreCase)]
    private static partial Regex DockerUsesRegex();

    /// <summary>
    /// Matches the scalar form "container: IMAGE", capturing the image reference.
    /// </summary>
    /// <returns>The compiled regular expression for scalar container keys.</returns>
    [GeneratedRegex(@"^\s*container:\s*['""]?(?<ref>[^\s'""#]+)")]
    private static partial Regex ScalarContainerRegex();

    /// <summary>
    /// Matches an "image: IMAGE" key, capturing the image reference.
    /// </summary>
    /// <returns>The compiled regular expression for image keys.</returns>
    [GeneratedRegex(@"^\s*image:\s*['""]?(?<ref>[^\s'""#]+)")]
    private static partial Regex ImageKeyRegex();

    /// <summary>
    /// Checks docker:// actions and every job's container and service images.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per image with a floating tag.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        for (int i = 0; i < document.Lines.Length; i++)
        {
            Match match = DockerUsesRegex().Match(document.Lines[i]);
            Finding? finding = match.Success
                ? CheckReference(document, i + 1, match.Groups["ref"].Value)
                : null;
            if (finding != null)
            {
                yield return finding;
            }
        }

        foreach (JobBlock job in FindJobs(document))
        {
            foreach (Finding finding in CheckJobContainer(document, job))
            {
                yield return finding;
            }

            // Restricting image: keys to the services block avoids flagging
            // unrelated "image:" inputs of steps.
            int servicesLine = FindChildKey(document, job.StartLine, job.EndLine, "services");
            if (servicesLine > 0)
            {
                foreach (Finding finding in CheckImageKeys(document, servicesLine, FindBlockEnd(document, servicesLine)))
                {
                    yield return finding;
                }
            }
        }
    }

    /// <summary>
    /// Checks a job's "container:" entry in both its scalar and block forms.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="job">The job to inspect.</param>
    /// <returns>Findings for the container image, if it floats.</returns>
    private IEnumerable<Finding> CheckJobContainer(WorkflowDocument document, JobBlock job)
    {
        int containerLine = FindChildKey(document, job.StartLine, job.EndLine, "container");
        if (containerLine == 0)
        {
            yield break;
        }

        Match scalar = ScalarContainerRegex().Match(document.Lines[containerLine - 1]);
        if (scalar.Success)
        {
            Finding? finding = CheckReference(document, containerLine, scalar.Groups["ref"].Value);
            if (finding != null)
            {
                yield return finding;
            }

            yield break;
        }

        foreach (Finding finding in CheckImageKeys(document, containerLine, FindBlockEnd(document, containerLine)))
        {
            yield return finding;
        }
    }

    /// <summary>
    /// Checks every "image:" key within a line range.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="startLine">1-based first line of the range.</param>
    /// <param name="endLine">1-based last line of the range.</param>
    /// <returns>Findings for images with a floating tag.</returns>
    private IEnumerable<Finding> CheckImageKeys(WorkflowDocument document, int startLine, int endLine)
    {
        for (int line = startLine; line <= endLine; line++)
        {
            Match match = ImageKeyRegex().Match(document.Lines[line - 1]);
            if (!match.Success)
            {
                continue;
            }

            Finding? finding = CheckReference(document, line, match.Groups["ref"].Value);
            if (finding != null)
            {
                yield return finding;
            }
        }
    }

    /// <summary>
    /// Decides whether an image reference floats and builds the finding if so.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the reference.</param>
    /// <param name="reference">Image reference such as "node:latest" or "localhost:5000/app".</param>
    /// <returns>A finding, or null when the image has an explicit tag or a digest.</returns>
    private Finding? CheckReference(WorkflowDocument document, int lineNumber, string reference)
    {
        // Expressions and shell variables resolve at run time and cannot be judged here.
        if (reference.StartsWith('$'))
        {
            return null;
        }

        // A digest ("@sha256:...") is the strongest pin, whatever the tag.
        if (reference.Contains('@'))
        {
            return null;
        }

        // Only the last path segment can carry a tag; a colon earlier belongs
        // to a registry port such as "localhost:5000/app".
        string lastSegment = reference[(reference.LastIndexOf('/') + 1)..];
        int colon = lastSegment.IndexOf(':');

        if (colon < 0)
        {
            return CreateFinding(document, lineNumber, reference, "has no tag, so it defaults to ':latest'");
        }

        string tag = lastSegment[(colon + 1)..];
        return tag.Equals("latest", StringComparison.OrdinalIgnoreCase)
            ? CreateFinding(document, lineNumber, reference, "uses the floating ':latest' tag")
            : null;
    }

    /// <summary>
    /// Builds the finding reported for one floating image reference.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the reference.</param>
    /// <param name="reference">The image reference.</param>
    /// <param name="reason">Why the reference floats, shown in the message.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateFinding(WorkflowDocument document, int lineNumber, string reference, string reason)
    {
        return new Finding(
            Id,
            Name,
            Severity.Medium,
            document.FilePath,
            lineNumber,
            $"Container image '{reference}' {reason}; a changed image would silently alter the code running in this pipeline.",
            "Pin the image to an explicit version tag and, for a stronger guarantee, to its digest, for example 'node:20.11.1@sha256:<digest>'.");
    }
}
