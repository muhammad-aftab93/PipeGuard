using PipeGuard.Core.Rules;

namespace PipeGuard.Core;

/// <summary>
/// Runs a set of rules over workflow documents and collects findings.
/// </summary>
public sealed class Scanner
{
    private readonly IReadOnlyList<IRule> _rules;

    /// <summary>
    /// Creates a scanner with the given rules.
    /// </summary>
    /// <param name="rules">Rules to run, in report order.</param>
    public Scanner(IReadOnlyList<IRule> rules)
    {
        _rules = rules;
    }

    /// <summary>
    /// Creates a scanner with all ten MVP rules (PG001–PG010).
    /// New rules are added here; IDs are never reused.
    /// </summary>
    /// <returns>A scanner ready for normal use.</returns>
    public static Scanner CreateDefault()
    {
        return new Scanner(new IRule[]
        {
            new UnpinnedActionRule(),
            new PullRequestTargetRule(),
            new ScriptInjectionRule(),
            new PermissionsRule(),
            new SecretExposureRule(),
            new RemoteScriptExecutionRule(),
            new CheckoutCredentialsRule(),
            new BroadOidcRule(),
            new SelfHostedRunnerRule(),
            new UnpinnedContainerRule()
        });
    }

    /// <summary>
    /// Scans one already-loaded workflow document.
    /// </summary>
    /// <param name="document">The workflow to check.</param>
    /// <returns>Findings sorted by line number, then rule ID.</returns>
    public IReadOnlyList<Finding> Scan(WorkflowDocument document)
    {
        // Materialise once so callers can count and sort without re-running rules.
        return _rules
            .SelectMany(rule => rule.Evaluate(document))
            .OrderBy(finding => finding.LineNumber)
            .ThenBy(finding => finding.RuleId, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// Scans workflow text directly; mainly used by tests and the benchmark.
    /// </summary>
    /// <param name="label">Name shown as the file path in findings.</param>
    /// <param name="text">Workflow YAML content.</param>
    /// <returns>Findings for the given text.</returns>
    public IReadOnlyList<Finding> ScanText(string label, string text)
    {
        return Scan(new WorkflowDocument(label, text));
    }

    /// <summary>
    /// Scans a single workflow file or every workflow file under a directory.
    /// For a directory, ".github/workflows" is preferred when it exists;
    /// otherwise all .yml/.yaml files below the directory are scanned.
    /// </summary>
    /// <param name="path">File or directory path given by the user.</param>
    /// <returns>Findings from all scanned files.</returns>
    public IReadOnlyList<Finding> ScanPath(string path)
    {
        var findings = new List<Finding>();
        foreach (string file in FindWorkflowFiles(path))
        {
            findings.AddRange(Scan(WorkflowDocument.FromFile(file)));
        }

        return findings;
    }

    /// <summary>
    /// Resolves a user-supplied path to the workflow files it represents.
    /// </summary>
    /// <param name="path">File or directory path given by the user.</param>
    /// <returns>Workflow file paths to scan, in alphabetical order.</returns>
    /// <exception cref="FileNotFoundException">The path does not exist.</exception>
    public static IReadOnlyList<string> FindWorkflowFiles(string path)
    {
        if (File.Exists(path))
        {
            return new[] { path };
        }

        if (!Directory.Exists(path))
        {
            throw new FileNotFoundException($"Path not found: {path}", path);
        }

        // Prefer the conventional workflow folder so scanning a repository
        // root does not pick up unrelated YAML (docker-compose, configs).
        string workflowsDir = Path.Combine(path, ".github", "workflows");
        string searchRoot = Directory.Exists(workflowsDir) ? workflowsDir : path;

        return Directory
            .EnumerateFiles(searchRoot, "*.*", SearchOption.AllDirectories)
            .Where(IsWorkflowFileName)
            .OrderBy(file => file, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Determines whether a file name looks like a workflow YAML file.
    /// </summary>
    /// <param name="filePath">Candidate file path.</param>
    /// <returns>True for .yml and .yaml files.</returns>
    private static bool IsWorkflowFileName(string filePath)
    {
        return filePath.EndsWith(".yml", StringComparison.OrdinalIgnoreCase)
            || filePath.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase);
    }
}
