using System.Text.RegularExpressions;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG001: third-party actions must be pinned to a full commit SHA.
/// A tag or branch (for example "actions/checkout@v4") can be moved by the
/// action owner or an attacker who compromises the account, silently changing
/// the code that runs with access to repository secrets.
/// Reference: GitHub Docs, "Security hardening for GitHub Actions".
/// </summary>
public sealed partial class UnpinnedActionRule : IRule
{
    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG001";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Unpinned third-party action";

    /// <summary>
    /// Matches a "uses:" value, capturing the action reference.
    /// The optional "- " prefix is written as (?:-\s*) so it never overlaps the
    /// leading \s*; adjacent overlapping quantifiers backtrack quadratically on
    /// long whitespace runs in untrusted files.
    /// </summary>
    /// <returns>The compiled regular expression for "uses:" lines.</returns>
    [GeneratedRegex(@"^\s*(?:-\s*)?uses:\s*['""]?([^\s'""#]+)", RegexOptions.IgnoreCase)]
    private static partial Regex UsesLineRegex();

    /// <summary>
    /// Checks every "uses:" line and flags references that are not a full
    /// 40-character commit SHA.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per unpinned action reference.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        for (int i = 0; i < document.Lines.Length; i++)
        {
            Match match = UsesLineRegex().Match(document.Lines[i]);
            if (!match.Success)
            {
                continue; // Not a "uses:" line, nothing to check.
            }

            string reference = match.Groups[1].Value;
            if (IsLocalOrDockerReference(reference))
            {
                continue; // Local actions and docker:// images are other rules' scope (docker:// is PG010).
            }

            if (!IsPinnedToCommitSha(reference))
            {
                yield return CreateFinding(document, i + 1, reference);
            }
        }
    }

    /// <summary>
    /// Determines whether a reference points to a local action or a Docker
    /// image, which this rule deliberately does not check.
    /// </summary>
    /// <param name="reference">The action reference after "uses:".</param>
    /// <returns>True for "./local" and "docker://..." references.</returns>
    private static bool IsLocalOrDockerReference(string reference)
    {
        // Local actions live in the same repository, so pinning does not apply.
        return reference.StartsWith("./", StringComparison.Ordinal)
            || reference.StartsWith("docker://", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Determines whether an action reference is pinned to a full commit SHA.
    /// </summary>
    /// <param name="reference">Reference such as "actions/checkout@11bd719...".</param>
    /// <returns>True only when the part after "@" is exactly 40 hex characters.</returns>
    private static bool IsPinnedToCommitSha(string reference)
    {
        int atIndex = reference.LastIndexOf('@');
        if (atIndex < 0)
        {
            return false; // No version at all: GitHub uses the default branch.
        }

        string version = reference[(atIndex + 1)..];
        // A full SHA-1 commit hash is 40 hexadecimal characters; tags like
        // "v4" and short SHAs can be moved or collided, so they do not count.
        return version.Length == 40 && version.All(Uri.IsHexDigit);
    }

    /// <summary>
    /// Builds the finding reported for one unpinned action.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the "uses:" entry.</param>
    /// <param name="reference">The unpinned action reference.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateFinding(WorkflowDocument document, int lineNumber, string reference)
    {
        return new Finding(
            Id,
            Name,
            Severity.High,
            document.FilePath,
            lineNumber,
            $"Action '{reference}' is not pinned to a full commit SHA; a moved tag or branch would silently change the code running in this pipeline.",
            "Pin the action to a full 40-character commit SHA, for example 'uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2', and let Dependabot propose updates.");
    }
}
