namespace PipeGuard.Core;

/// <summary>
/// A GitHub Actions workflow file loaded as raw text lines.
/// PipeGuard intentionally uses line-based analysis in the MVP instead of a
/// full YAML parser: the first rules only need line-level patterns, and this
/// keeps the tool dependency-free and fast. A YAML AST is planned for v0.2.
/// </summary>
public sealed class WorkflowDocument
{
    /// <summary>
    /// Creates a workflow document from already-loaded text.
    /// </summary>
    /// <param name="filePath">Path shown in findings (may be a label for tests).</param>
    /// <param name="text">Full workflow file content.</param>
    public WorkflowDocument(string filePath, string text)
    {
        FilePath = filePath;
        // Normalise line endings so line numbers match any editor on any OS.
        Lines = text.Replace("\r\n", "\n").Split('\n');
    }

    /// <summary>Path of the workflow file, as shown in findings.</summary>
    public string FilePath { get; }

    /// <summary>Workflow content split into lines (index 0 = line 1).</summary>
    public string[] Lines { get; }

    /// <summary>
    /// Loads a workflow document from disk.
    /// </summary>
    /// <param name="filePath">Path to a .yml or .yaml workflow file.</param>
    /// <returns>The loaded document.</returns>
    public static WorkflowDocument FromFile(string filePath)
    {
        // Read as UTF-8; workflow files are required to be UTF-8 by GitHub.
        return new WorkflowDocument(filePath, File.ReadAllText(filePath));
    }

    /// <summary>
    /// Checks whether any line contains the given text (case-insensitive).
    /// </summary>
    /// <param name="needle">Text to search for, for example "pull_request_target".</param>
    /// <returns>True when at least one line contains the text.</returns>
    public bool Contains(string needle)
    {
        // Simple linear scan: workflow files are small (hundreds of lines).
        return Lines.Any(line => line.Contains(needle, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Finds the 1-based line numbers of all lines containing the given text.
    /// </summary>
    /// <param name="needle">Text to search for (case-insensitive).</param>
    /// <returns>Matching 1-based line numbers, in file order.</returns>
    public IEnumerable<int> FindLines(string needle)
    {
        // Yield lazily so rules can stop at the first match if they want to.
        for (int i = 0; i < Lines.Length; i++)
        {
            if (Lines[i].Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                yield return i + 1; // Convert 0-based index to 1-based line number.
            }
        }
    }
}
