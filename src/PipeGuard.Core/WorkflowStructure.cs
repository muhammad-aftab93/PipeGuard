using System.Text.RegularExpressions;

namespace PipeGuard.Core;

/// <summary>
/// Indentation-based helpers that read the shape of a workflow (jobs, steps,
/// child keys, run scripts, expressions) without a YAML parser. Like
/// <see cref="WorkflowDocument"/>, this is a deliberate MVP trade-off: it
/// assumes block-style YAML with space indentation and does not understand
/// flow style, anchors, or multi-line expressions.
/// Workflow files are untrusted input, so every scan here is linear in file
/// size and avoids regexes that can backtrack catastrophically.
/// </summary>
internal static partial class WorkflowStructure
{
    /// <summary>A job and the 1-based, inclusive line range it occupies.</summary>
    /// <param name="Name">The job ID, for example "build".</param>
    /// <param name="StartLine">1-based line of the job key.</param>
    /// <param name="EndLine">1-based line of the last content line in the job.</param>
    internal readonly record struct JobBlock(string Name, int StartLine, int EndLine);

    /// <summary>A step and the 1-based, inclusive line range it occupies.</summary>
    /// <param name="StartLine">1-based line of the step's leading "- ".</param>
    /// <param name="EndLine">1-based line of the last content line in the step.</param>
    internal readonly record struct StepBlock(int StartLine, int EndLine);

    /// <summary>One line of shell script taken from a "run:" step.</summary>
    /// <param name="LineNumber">1-based line in the workflow file.</param>
    /// <param name="Text">Trimmed script text for that line.</param>
    internal readonly record struct ScriptLine(int LineNumber, string Text);

    /// <summary>A "${{ ... }}" expression found on a single line.</summary>
    /// <param name="Start">0-based index of the opening "${{".</param>
    /// <param name="Length">Length of the whole expression including delimiters.</param>
    /// <param name="Body">Text between the delimiters.</param>
    internal readonly record struct Expression(int Start, int Length, string Body);

    /// <summary>
    /// Matches a "key:" line, capturing the key name.
    /// </summary>
    /// <returns>The compiled regular expression for mapping-key lines.</returns>
    [GeneratedRegex(@"^ *(?<key>[A-Za-z0-9_.\-]+):(?: |$)")]
    private static partial Regex KeyLineRegex();

    /// <summary>
    /// Matches a "run:" key (optionally after "- "), capturing its indentation
    /// column and any value on the same line.
    /// </summary>
    /// <returns>The compiled regular expression for "run:" lines.</returns>
    [GeneratedRegex(@"^(?<lead> *(?:- +)?)run:(?: +(?<value>.*))?$")]
    private static partial Regex RunKeyRegex();

    /// <summary>
    /// Counts the leading whitespace characters of a line.
    /// </summary>
    /// <param name="line">One workflow line.</param>
    /// <returns>The indentation width.</returns>
    internal static int IndentOf(string line)
    {
        return line.Length - line.TrimStart().Length;
    }

    /// <summary>
    /// Determines whether a line carries no YAML content.
    /// </summary>
    /// <param name="line">One workflow line.</param>
    /// <returns>True for empty, whitespace-only, and comment-only lines.</returns>
    internal static bool IsBlankOrComment(string line)
    {
        string trimmed = line.TrimStart();
        return trimmed.Length == 0 || trimmed[0] == '#';
    }

    /// <summary>
    /// Determines whether a line starts a YAML sequence item ("- ...").
    /// </summary>
    /// <param name="line">One workflow line.</param>
    /// <returns>True when the first non-blank characters are "- " or a lone "-".</returns>
    internal static bool IsListItem(string line)
    {
        string trimmed = line.TrimStart();
        return trimmed == "-" || trimmed.StartsWith("- ", StringComparison.Ordinal);
    }

    /// <summary>
    /// Removes a trailing YAML comment from a line.
    /// </summary>
    /// <param name="line">One workflow line.</param>
    /// <returns>The line up to, but excluding, the first "#" that starts a comment.</returns>
    internal static string StripComment(string line)
    {
        for (int i = 0; i < line.Length; i++)
        {
            // A "#" only starts a comment at the line start or after whitespace.
            if (line[i] == '#' && (i == 0 || char.IsWhiteSpace(line[i - 1])))
            {
                return line[..i];
            }
        }

        return line;
    }

    /// <summary>
    /// Finds a key at indentation zero, for example "permissions:" or "jobs:".
    /// </summary>
    /// <param name="document">The workflow to search.</param>
    /// <param name="key">Key text without the colon (quotes included when present in the file).</param>
    /// <returns>The 1-based line number, or 0 when the key is absent.</returns>
    internal static int FindTopLevelKey(WorkflowDocument document, string key)
    {
        string prefix = key + ":";
        for (int i = 0; i < document.Lines.Length; i++)
        {
            // Block scalars are always indented, so column 0 is a real key.
            if (document.Lines[i].StartsWith(prefix, StringComparison.Ordinal))
            {
                return i + 1;
            }
        }

        return 0;
    }

    /// <summary>
    /// Finds the last line belonging to the block opened by a key line.
    /// </summary>
    /// <param name="document">The workflow to search.</param>
    /// <param name="startLine">1-based line of the key that opens the block.</param>
    /// <returns>The 1-based line of the last content line of the block.</returns>
    internal static int FindBlockEnd(WorkflowDocument document, int startLine)
    {
        int keyIndent = IndentOf(document.Lines[startLine - 1]);
        int end = startLine;

        for (int i = startLine; i < document.Lines.Length; i++)
        {
            string line = document.Lines[i];
            if (IsBlankOrComment(line))
            {
                continue; // Blank and comment lines never end or extend a block.
            }

            int indent = IndentOf(line);
            // YAML allows a sequence at the same indent as its parent key
            // ("runs-on:\n- self-hosted"); those items still belong to the block.
            bool isSameIndentItem = indent == keyIndent && IsListItem(line);
            if (indent <= keyIndent && !isSameIndentItem)
            {
                break;
            }

            end = i + 1;
        }

        return end;
    }

    /// <summary>
    /// Finds a direct child key of a block, such as "permissions:" inside a job.
    /// </summary>
    /// <param name="document">The workflow to search.</param>
    /// <param name="blockStartLine">1-based line of the parent key.</param>
    /// <param name="blockEndLine">1-based last line of the parent block.</param>
    /// <param name="key">Child key text without the colon.</param>
    /// <returns>The 1-based line of the child key, or 0 when it is absent.</returns>
    internal static int FindChildKey(WorkflowDocument document, int blockStartLine, int blockEndLine, string key)
    {
        string prefix = key + ":";
        int childIndent = -1;

        for (int i = blockStartLine; i < blockEndLine; i++)
        {
            string line = document.Lines[i];
            if (IsBlankOrComment(line))
            {
                continue;
            }

            int indent = IndentOf(line);
            // The first content line fixes the child indentation; deeper lines
            // belong to grandchildren and must not be mistaken for children.
            if (childIndent < 0)
            {
                childIndent = indent;
            }

            if (indent == childIndent && line.AsSpan(indent).StartsWith(prefix, StringComparison.Ordinal))
            {
                return i + 1;
            }
        }

        return 0;
    }

    /// <summary>
    /// Splits the "jobs:" mapping into one block per job.
    /// </summary>
    /// <param name="document">The workflow to read.</param>
    /// <returns>Jobs in file order; empty when the workflow has no "jobs:" key.</returns>
    internal static IReadOnlyList<JobBlock> FindJobs(WorkflowDocument document)
    {
        var jobs = new List<JobBlock>();
        int jobsLine = FindTopLevelKey(document, "jobs");
        if (jobsLine == 0)
        {
            return jobs;
        }

        int blockEnd = FindBlockEnd(document, jobsLine);
        int jobIndent = -1;
        string? currentName = null;
        int currentStart = 0;
        int lastContentLine = jobsLine;

        for (int i = jobsLine; i < blockEnd; i++)
        {
            string line = document.Lines[i];
            if (IsBlankOrComment(line))
            {
                continue;
            }

            int lineNumber = i + 1;
            // The first content line under "jobs:" fixes the indentation of job IDs.
            if (jobIndent < 0)
            {
                jobIndent = IndentOf(line);
            }

            Match keyMatch = KeyLineRegex().Match(line);
            if (IndentOf(line) == jobIndent && keyMatch.Success)
            {
                if (currentName != null)
                {
                    jobs.Add(new JobBlock(currentName, currentStart, lastContentLine));
                }

                currentName = keyMatch.Groups["key"].Value;
                currentStart = lineNumber;
            }

            lastContentLine = lineNumber;
        }

        if (currentName != null)
        {
            jobs.Add(new JobBlock(currentName, currentStart, lastContentLine));
        }

        return jobs;
    }

    /// <summary>
    /// Splits a job's "steps:" list into one block per step.
    /// </summary>
    /// <param name="document">The workflow to read.</param>
    /// <param name="job">The job whose steps are wanted.</param>
    /// <returns>Steps in file order; empty when the job has no "steps:" key.</returns>
    internal static IReadOnlyList<StepBlock> FindSteps(WorkflowDocument document, JobBlock job)
    {
        var steps = new List<StepBlock>();
        int stepsLine = FindChildKey(document, job.StartLine, job.EndLine, "steps");
        if (stepsLine == 0)
        {
            return steps;
        }

        int blockEnd = FindBlockEnd(document, stepsLine);
        int stepIndent = -1;
        int currentStart = 0;
        int lastContentLine = stepsLine;

        for (int i = stepsLine; i < blockEnd; i++)
        {
            string line = document.Lines[i];
            if (IsBlankOrComment(line))
            {
                continue;
            }

            int lineNumber = i + 1;
            if (stepIndent < 0)
            {
                stepIndent = IndentOf(line);
            }

            // Only list items at the first item's indentation start a new step;
            // deeper "- " lines are nested lists inside a step.
            if (IndentOf(line) == stepIndent && IsListItem(line))
            {
                if (currentStart != 0)
                {
                    steps.Add(new StepBlock(currentStart, lastContentLine));
                }

                currentStart = lineNumber;
            }

            lastContentLine = lineNumber;
        }

        if (currentStart != 0)
        {
            steps.Add(new StepBlock(currentStart, lastContentLine));
        }

        return steps;
    }

    /// <summary>
    /// Enumerates shell script lines from every "run:" step, covering both
    /// inline values and block scalars ("run: |" or "run: >").
    /// </summary>
    /// <param name="document">The workflow to read.</param>
    /// <returns>Script lines in file order, without shell comment lines.</returns>
    internal static IEnumerable<ScriptLine> FindRunScriptLines(WorkflowDocument document)
    {
        string[] lines = document.Lines;

        for (int i = 0; i < lines.Length; i++)
        {
            Match match = RunKeyRegex().Match(lines[i]);
            if (!match.Success)
            {
                continue;
            }

            string value = match.Groups["value"].Value.Trim();
            // The column of "run" (not of the "- ") decides where the block ends,
            // so a sibling key such as "shell:" is not mistaken for script text.
            int keyColumn = match.Groups["lead"].Length;
            bool isBlockScalar = value.Length > 0 && (value[0] == '|' || value[0] == '>');

            if (!isBlockScalar)
            {
                if (value.Length > 0 && value[0] != '#')
                {
                    yield return new ScriptLine(i + 1, value);
                }

                continue;
            }

            int next = i + 1;
            while (next < lines.Length)
            {
                string line = lines[next];
                if (string.IsNullOrWhiteSpace(line))
                {
                    next++; // Blank lines can appear inside a block scalar.
                    continue;
                }

                if (IndentOf(line) <= keyColumn)
                {
                    break;
                }

                string text = line.Trim();
                // Shell comments are not executed, so commented-out commands
                // must not be reported.
                if (text[0] != '#')
                {
                    yield return new ScriptLine(next + 1, text);
                }

                next++;
            }

            i = next - 1; // Resume scanning right after the block.
        }
    }

    /// <summary>
    /// Finds every "${{ ... }}" expression on a line.
    /// </summary>
    /// <param name="line">One workflow line or script line.</param>
    /// <returns>Expressions in order of appearance.</returns>
    internal static IEnumerable<Expression> FindExpressions(string line)
    {
        // IndexOf scanning stays linear; a regex over "${{" could go quadratic
        // on a long line of unterminated openers.
        int position = 0;
        while (position < line.Length)
        {
            int start = line.IndexOf("${{", position, StringComparison.Ordinal);
            if (start < 0)
            {
                yield break;
            }

            int end = line.IndexOf("}}", start + 3, StringComparison.Ordinal);
            if (end < 0)
            {
                yield break;
            }

            yield return new Expression(start, end + 2 - start, line.Substring(start + 3, end - start - 3));
            position = end + 2;
        }
    }

    /// <summary>
    /// Splits text into identifier-like words (letters, digits, "_" and "-").
    /// </summary>
    /// <param name="text">Text to split.</param>
    /// <returns>The words in order; "self-hosted" stays one word.</returns>
    internal static IEnumerable<string> EnumerateWords(string text)
    {
        int start = -1;
        for (int i = 0; i <= text.Length; i++)
        {
            bool isWord = i < text.Length && IsWordChar(text[i]);
            if (isWord && start < 0)
            {
                start = i;
            }
            else if (!isWord && start >= 0)
            {
                yield return text.Substring(start, i - start);
                start = -1;
            }
        }
    }

    /// <summary>
    /// Finds a whole word (case-insensitive) inside text.
    /// </summary>
    /// <param name="text">Text to search.</param>
    /// <param name="word">Word to find, for example "curl" or "Invoke-WebRequest".</param>
    /// <returns>The 0-based index of the first whole-word match, or -1.</returns>
    internal static int IndexOfWord(string text, string word)
    {
        int position = 0;
        while (position < text.Length)
        {
            int index = text.IndexOf(word, position, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
            {
                return -1;
            }

            int after = index + word.Length;
            bool startsOnBoundary = index == 0 || !IsWordChar(text[index - 1]);
            bool endsOnBoundary = after >= text.Length || !IsWordChar(text[after]);
            if (startsOnBoundary && endsOnBoundary)
            {
                return index;
            }

            position = index + 1;
        }

        return -1;
    }

    /// <summary>
    /// Checks whether text begins with a whole word (case-insensitive).
    /// </summary>
    /// <param name="text">Text to test.</param>
    /// <param name="word">Word the text should start with.</param>
    /// <returns>True when the word is followed by a non-word character or the end.</returns>
    internal static bool StartsWithWord(ReadOnlySpan<char> text, string word)
    {
        return text.StartsWith(word, StringComparison.OrdinalIgnoreCase)
            && (text.Length == word.Length || !IsWordChar(text[word.Length]));
    }

    /// <summary>
    /// Determines whether a character can be part of a shell or YAML word.
    /// </summary>
    /// <param name="character">Character to test.</param>
    /// <returns>True for letters, digits, "_" and "-".</returns>
    private static bool IsWordChar(char character)
    {
        return char.IsLetterOrDigit(character) || character == '_' || character == '-';
    }
}
