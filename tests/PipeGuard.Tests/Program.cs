using PipeGuard.Core;

namespace PipeGuard.Tests;

/// <summary>
/// Minimal dependency-free test runner. Each test feeds a small workflow
/// snippet to the scanner and checks which rules fired. Exit code 0 means
/// every test passed, so CI can run this project directly. (xUnit migration
/// is planned once the rule set stabilises; see PLAN.md.)
/// </summary>
internal static class Program
{
    private static int _passed;
    private static int _failed;

    /// <summary>
    /// Runs all rule tests and reports a summary.
    /// </summary>
    /// <returns>0 when all tests pass, 1 otherwise.</returns>
    private static int Main()
    {
        TestUnpinnedActionRule();
        TestPullRequestTargetRule();
        TestScriptInjectionRule();

        Console.WriteLine();
        Console.WriteLine($"Tests: {_passed} passed, {_failed} failed.");
        return _failed == 0 ? 0 : 1;
    }

    /// <summary>
    /// PG001: tag-pinned and unversioned actions are flagged; SHA-pinned and
    /// local actions are not.
    /// </summary>
    private static void TestUnpinnedActionRule()
    {
        ExpectRule("PG001 flags tag pin", "PG001", """
            jobs:
              build:
                steps:
                  - uses: actions/checkout@v4
            """);

        ExpectNoRule("PG001 accepts full SHA pin", "PG001", """
            jobs:
              build:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
            """);

        ExpectRule("PG001 flags missing version", "PG001", """
            jobs:
              build:
                steps:
                  - uses: actions/setup-dotnet
            """);

        ExpectNoRule("PG001 ignores local action", "PG001", """
            jobs:
              build:
                steps:
                  - uses: ./.github/actions/build
            """);
    }

    /// <summary>
    /// PG002: pull_request_target plus PR-head checkout is flagged; the same
    /// checkout under the plain pull_request trigger is not.
    /// </summary>
    private static void TestPullRequestTargetRule()
    {
        ExpectRule("PG002 flags pwn request pattern", "PG002", """
            on: pull_request_target
            jobs:
              build:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
            """);

        ExpectNoRule("PG002 ignores pull_request trigger", "PG002", """
            on: pull_request
            jobs:
              build:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                    with:
                      ref: ${{ github.event.pull_request.head.sha }}
            """);

        ExpectNoRule("PG002 ignores base checkout under pull_request_target", "PG002", """
            on: pull_request_target
            jobs:
              label:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
            """);
    }

    /// <summary>
    /// PG003: untrusted interpolation in inline and block run scripts is
    /// flagged; passing the value through env: is not.
    /// </summary>
    private static void TestScriptInjectionRule()
    {
        ExpectRule("PG003 flags inline injection", "PG003", """
            on: issues
            jobs:
              greet:
                steps:
                  - run: echo "Title is ${{ github.event.issue.title }}"
            """);

        ExpectRule("PG003 flags block injection", "PG003", """
            on: pull_request
            jobs:
              greet:
                steps:
                  - run: |
                      echo "Branch: ${{ github.head_ref }}"
                      dotnet build
            """);

        ExpectNoRule("PG003 accepts env indirection", "PG003", """
            on: issues
            jobs:
              greet:
                steps:
                  - env:
                      TITLE: ${{ github.event.issue.title }}
                    run: echo "Title is $TITLE"
            """);

        ExpectNoRule("PG003 ignores trusted context", "PG003", """
            on: push
            jobs:
              build:
                steps:
                  - run: echo "SHA ${{ github.sha }}"
            """);
    }

    /// <summary>
    /// Asserts that scanning the snippet produces at least one finding from
    /// the given rule.
    /// </summary>
    /// <param name="testName">Name shown in the test output.</param>
    /// <param name="ruleId">Rule expected to fire, for example "PG001".</param>
    /// <param name="workflowYaml">Workflow snippet to scan.</param>
    private static void ExpectRule(string testName, string ruleId, string workflowYaml)
    {
        IReadOnlyList<Finding> findings = Scanner.CreateDefault().ScanText("test.yml", workflowYaml);
        Report(testName, findings.Any(finding => finding.RuleId == ruleId));
    }

    /// <summary>
    /// Asserts that scanning the snippet produces no finding from the given rule.
    /// </summary>
    /// <param name="testName">Name shown in the test output.</param>
    /// <param name="ruleId">Rule expected to stay silent, for example "PG001".</param>
    /// <param name="workflowYaml">Workflow snippet to scan.</param>
    private static void ExpectNoRule(string testName, string ruleId, string workflowYaml)
    {
        IReadOnlyList<Finding> findings = Scanner.CreateDefault().ScanText("test.yml", workflowYaml);
        Report(testName, findings.All(finding => finding.RuleId != ruleId));
    }

    /// <summary>
    /// Records and prints one test result.
    /// </summary>
    /// <param name="testName">Name shown in the test output.</param>
    /// <param name="passed">Whether the test passed.</param>
    private static void Report(string testName, bool passed)
    {
        if (passed)
        {
            _passed++;
            Console.WriteLine($"PASS  {testName}");
        }
        else
        {
            _failed++;
            Console.WriteLine($"FAIL  {testName}");
        }
    }
}
