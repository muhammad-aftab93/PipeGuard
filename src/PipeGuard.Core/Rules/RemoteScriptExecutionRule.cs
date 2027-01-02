using static PipeGuard.Core.WorkflowStructure;

namespace PipeGuard.Core.Rules;

/// <summary>
/// PG006: remote scripts must not be downloaded and executed in one step.
/// Piping "curl" or "wget" output into a shell, or feeding it to "bash
/// &lt;(...)", "sh -c $(...)", or PowerShell "iex", runs whatever the server
/// returns with the job's secrets and token, with no chance to verify an
/// integrity checksum. Downloading to a file, verifying a checksum, and then
/// running it is not flagged. Commands split across lines with a trailing
/// backslash are a known blind spot of the line-based analysis.
/// Reference: GitHub Docs, "Security hardening for GitHub Actions";
/// CWE-494: download of code without integrity check.
/// </summary>
public sealed class RemoteScriptExecutionRule : IRule
{
    /// <summary>How many characters before a substitution to inspect for its command, bounding work on long lines.</summary>
    private const int PrefixWindow = 256;

    /// <summary>Words that download content from a URL (shell and PowerShell).</summary>
    private static readonly string[] Downloaders =
    {
        "curl", "wget", "irm", "iwr", "Invoke-RestMethod", "Invoke-WebRequest", "DownloadString"
    };

    /// <summary>Commands that execute the text they receive.</summary>
    private static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "bash", "sh", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "node",
        "pwsh", "powershell", "iex", "Invoke-Expression"
    };

    /// <summary>Commands that run the output of a substitution: interpreters plus eval and source.</summary>
    private static readonly HashSet<string> Wrappers = new(Interpreters, StringComparer.OrdinalIgnoreCase)
    {
        "eval", "source", "."
    };

    /// <summary>Substitution openers that hand a command's output to another command.</summary>
    private static readonly string[] SubstitutionOpeners = { "<(", "$(" };

    /// <summary>Separators between words of a shell command.</summary>
    private static readonly char[] WordSeparators = { ' ', '\t' };

    /// <summary>Stable rule identifier.</summary>
    public string Id => "PG006";

    /// <summary>Human-readable rule name.</summary>
    public string Name => "Remote script downloaded and executed without verification";

    /// <summary>
    /// Inspects every script line for download-and-execute patterns.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>One finding per offending script line.</returns>
    public IEnumerable<Finding> Evaluate(WorkflowDocument document)
    {
        foreach (ScriptLine script in FindRunScriptLines(document))
        {
            if (IsPipedToInterpreter(script.Text)
                || IsSubstitutedIntoInterpreter(script.Text)
                || IsInvokeExpressionOfDownload(script.Text))
            {
                yield return CreateFinding(document, script.LineNumber);
            }
        }
    }

    /// <summary>
    /// Detects "downloader | interpreter" pipelines such as "curl url | sudo bash".
    /// </summary>
    /// <param name="text">Script line text.</param>
    /// <returns>True when a download stage feeds directly into an interpreter stage.</returns>
    private static bool IsPipedToInterpreter(string text)
    {
        // Splitting on '|' also splits "||"; the empty stage between the bars
        // keeps "curl x || bash y" from looking like a pipeline.
        string[] stages = text.Split('|');
        for (int i = 0; i < stages.Length - 1; i++)
        {
            if (ContainsDownloader(stages[i]) && StartsWithInterpreter(stages[i + 1]))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Detects "bash &lt;(curl ...)" and "sh -c $(curl ...)" style substitutions.
    /// </summary>
    /// <param name="text">Script line text.</param>
    /// <returns>True when a download is substituted into an interpreter, eval, or source.</returns>
    private static bool IsSubstitutedIntoInterpreter(string text)
    {
        foreach (string opener in SubstitutionOpeners)
        {
            int position = 0;
            while (true)
            {
                int index = text.IndexOf(opener, position, StringComparison.Ordinal);
                if (index < 0)
                {
                    break;
                }

                position = index + opener.Length;
                if (!StartsWithDownloader(text.AsSpan(position).TrimStart()))
                {
                    continue;
                }

                // "VERSION=$(curl ...)" only captures output; the command that
                // consumes the substitution must be an interpreter-like wrapper.
                int from = Math.Max(0, index - PrefixWindow);
                if (Wrappers.Contains(FindLastCommandWord(text.Substring(from, index - from))))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Detects PowerShell "Invoke-Expression" applied to a downloaded string.
    /// </summary>
    /// <param name="text">Script line text.</param>
    /// <returns>True when the line both downloads and invokes an expression.</returns>
    private static bool IsInvokeExpressionOfDownload(string text)
    {
        bool invokesExpression = IndexOfWord(text, "iex") >= 0 || IndexOfWord(text, "Invoke-Expression") >= 0;
        return invokesExpression && ContainsDownloader(text);
    }

    /// <summary>
    /// Checks whether text contains any download command as a whole word.
    /// </summary>
    /// <param name="text">Text to search.</param>
    /// <returns>True when a downloader word is present.</returns>
    private static bool ContainsDownloader(string text)
    {
        return Downloaders.Any(downloader => IndexOfWord(text, downloader) >= 0);
    }

    /// <summary>
    /// Checks whether text starts with a download command.
    /// </summary>
    /// <param name="text">Text to test.</param>
    /// <returns>True when the first word is a downloader.</returns>
    private static bool StartsWithDownloader(ReadOnlySpan<char> text)
    {
        foreach (string downloader in Downloaders)
        {
            if (StartsWithWord(text, downloader))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Checks whether a pipeline stage begins with an interpreter, allowing a
    /// leading "sudo" and its flags.
    /// </summary>
    /// <param name="stage">One pipeline stage.</param>
    /// <returns>True when the stage runs an interpreter.</returns>
    private static bool StartsWithInterpreter(string stage)
    {
        string[] words = stage.Split(WordSeparators, StringSplitOptions.RemoveEmptyEntries);
        int index = 0;

        if (index < words.Length && words[index] == "sudo")
        {
            index++;
            while (index < words.Length && words[index].StartsWith('-'))
            {
                index++; // Skip sudo flags such as -E.
            }
        }

        return index < words.Length && Interpreters.Contains(Path.GetFileName(words[index]));
    }

    /// <summary>
    /// Finds the command word that precedes a substitution, ignoring flags and quotes.
    /// </summary>
    /// <param name="prefix">Script text before the substitution opener.</param>
    /// <returns>The last non-flag word, reduced to its file name; empty when none.</returns>
    private static string FindLastCommandWord(string prefix)
    {
        string[] words = prefix.Split(WordSeparators, StringSplitOptions.RemoveEmptyEntries);
        for (int i = words.Length - 1; i >= 0; i--)
        {
            string word = words[i].Trim('"', '\'', '`', '(');
            if (word.Length == 0 || word.StartsWith('-'))
            {
                continue; // Quotes and flags such as -c sit between the command and "$(".
            }

            return Path.GetFileName(word);
        }

        return string.Empty;
    }

    /// <summary>
    /// Builds the finding reported for one download-and-execute line.
    /// </summary>
    /// <param name="document">The workflow file being checked.</param>
    /// <param name="lineNumber">1-based line of the script.</param>
    /// <returns>The finding to report.</returns>
    private Finding CreateFinding(WorkflowDocument document, int lineNumber)
    {
        return new Finding(
            Id,
            Name,
            Severity.High,
            document.FilePath,
            lineNumber,
            "A remote script is downloaded and executed in one step; whatever the server returns (including after a compromise) runs with this job's secrets and token, with no integrity check.",
            "Download the script to a file, verify a pinned checksum (for example 'echo \"<sha256>  install.sh\" | sha256sum -c -'), then run it. Prefer a SHA-pinned action or a package manager over piping remote code into a shell.");
    }
}
