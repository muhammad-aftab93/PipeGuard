using System.Text.Json;
using PipeGuard.Core;

namespace PipeGuard;

/// <summary>
/// Command-line entry point: "pipeguard scan &lt;path&gt; [--format text|json]".
/// Exit codes: 0 = no findings, 1 = findings reported, 2 = usage error.
/// </summary>
internal static class Program
{
    /// <summary>
    /// Parses arguments, runs the scan, and prints the report.
    /// </summary>
    /// <param name="args">Command-line arguments.</param>
    /// <returns>Process exit code (0 clean, 1 findings, 2 usage error).</returns>
    private static int Main(string[] args)
    {
        if (!TryParseArguments(args, out string path, out string format))
        {
            PrintUsage();
            return 2;
        }

        IReadOnlyList<Finding> findings;
        try
        {
            findings = Scanner.CreateDefault().ScanPath(path);
        }
        catch (FileNotFoundException exception)
        {
            Console.Error.WriteLine(exception.Message);
            return 2;
        }

        if (format == "json")
        {
            PrintJsonReport(findings);
        }
        else
        {
            PrintTextReport(findings);
        }

        // Non-zero exit lets CI fail the job when weaknesses are found.
        return findings.Count == 0 ? 0 : 1;
    }

    /// <summary>
    /// Parses "scan &lt;path&gt; [--format text|json]" arguments.
    /// </summary>
    /// <param name="args">Raw command-line arguments.</param>
    /// <param name="path">The file or directory to scan, when parsing succeeds.</param>
    /// <param name="format">Output format: "text" (default) or "json".</param>
    /// <returns>True when the arguments are valid.</returns>
    private static bool TryParseArguments(string[] args, out string path, out string format)
    {
        path = string.Empty;
        format = "text";

        if (args.Length < 2 || args[0] != "scan")
        {
            return false;
        }

        path = args[1];

        // Only one optional flag is supported in the MVP; keep parsing strict
        // so typos fail loudly instead of being silently ignored.
        for (int i = 2; i < args.Length; i++)
        {
            if (args[i] == "--format" && i + 1 < args.Length
                && (args[i + 1] == "text" || args[i + 1] == "json"))
            {
                format = args[i + 1];
                i++; // Skip the format value on the next iteration.
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Prints findings in human-readable form, including the fix for each.
    /// </summary>
    /// <param name="findings">Findings to print.</param>
    private static void PrintTextReport(IReadOnlyList<Finding> findings)
    {
        if (findings.Count == 0)
        {
            Console.WriteLine("PipeGuard: no findings. ✔");
            return;
        }

        foreach (Finding finding in findings)
        {
            Console.WriteLine(finding.ToDisplayLine());
            Console.WriteLine($"    Fix: {finding.Fix}");
        }

        Console.WriteLine();
        Console.WriteLine($"PipeGuard: {findings.Count} finding(s).");
    }

    /// <summary>
    /// Prints findings as JSON for tools and the benchmark harness.
    /// </summary>
    /// <param name="findings">Findings to print.</param>
    private static void PrintJsonReport(IReadOnlyList<Finding> findings)
    {
        // Severity is serialised as its name so reports stay readable.
        var options = new JsonSerializerOptions { WriteIndented = true };
        options.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
        Console.WriteLine(JsonSerializer.Serialize(findings, options));
    }

    /// <summary>
    /// Prints command usage to standard error.
    /// </summary>
    private static void PrintUsage()
    {
        Console.Error.WriteLine("Usage: pipeguard scan <file-or-directory> [--format text|json]");
        Console.Error.WriteLine("Example: pipeguard scan .github/workflows");
    }
}
