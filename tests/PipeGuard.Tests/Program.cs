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
        TestPermissionsRule();
        TestSecretExposureRule();
        TestRemoteScriptExecutionRule();
        TestCheckoutCredentialsRule();
        TestBroadOidcRule();
        TestSelfHostedRunnerRule();
        TestUnpinnedContainerRule();
        TestHostileLongLines();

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
    /// PG004: write-all and workflow-level write scopes are flagged, as is a
    /// workflow with no permissions at all; least-privilege setups and
    /// job-level write scopes are not.
    /// </summary>
    private static void TestPermissionsRule()
    {
        ExpectRule("PG004 flags write-all", "PG004", """
            on: push
            permissions: write-all
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: dotnet build
            """);

        ExpectRule("PG004 flags workflow-level write scope", "PG004", """
            on: push
            permissions:
              contents: write
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: dotnet build
            """);

        ExpectRule("PG004 flags job-level write-all", "PG004", """
            on: push
            permissions:
              contents: read
            jobs:
              build:
                runs-on: ubuntu-latest
                permissions: write-all
                steps:
                  - run: dotnet build
            """);

        ExpectRule("PG004 flags missing permissions", "PG004", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: dotnet build
            """);

        ExpectNoRule("PG004 accepts workflow-level read", "PG004", """
            on: push
            permissions:
              contents: read
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: dotnet build
            """);

        ExpectNoRule("PG004 accepts job-level write scope", "PG004", """
            on: push
            permissions:
              contents: read
            jobs:
              release:
                runs-on: ubuntu-latest
                permissions:
                  contents: write
                steps:
                  - run: dotnet publish
            """);

        ExpectNoRule("PG004 accepts permissions set on every job", "PG004", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - run: dotnet build
              test:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                steps:
                  - run: dotnet test
            """);

        ExpectNoRule("PG004 leaves id-token to PG008", "PG004", """
            on: push
            permissions:
              contents: read
              id-token: write
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: dotnet build
            """);
    }

    /// <summary>
    /// PG005: echoing a secret and embedding one in a URL are flagged; passing
    /// a secret through env:, writing it to a file, and echoing non-secret
    /// contexts are not.
    /// </summary>
    private static void TestSecretExposureRule()
    {
        ExpectRule("PG005 flags echoed secret", "PG005", """
            on: push
            jobs:
              deploy:
                steps:
                  - run: echo "key is ${{ secrets.DEPLOY_KEY }}"
            """);

        ExpectRule("PG005 flags echoed secret in block script", "PG005", """
            on: push
            jobs:
              deploy:
                steps:
                  - run: |
                      dotnet build
                      printf '%s' "${{ secrets.DEPLOY_KEY }}"
            """);

        ExpectRule("PG005 flags toJSON(secrets) dump", "PG005", """
            on: push
            jobs:
              debug:
                steps:
                  - run: echo '${{ toJSON(secrets) }}'
            """);

        ExpectRule("PG005 flags secret in URL userinfo", "PG005", """
            on: push
            jobs:
              mirror:
                steps:
                  - run: git clone https://ci:${{ secrets.MIRROR_TOKEN }}@example.com/repo.git
            """);

        ExpectRule("PG005 flags secret in URL query string", "PG005", """
            on: push
            jobs:
              notify:
                steps:
                  - run: curl "https://api.example.com/v1/notify?key=${{ secrets.API_KEY }}"
            """);

        ExpectNoRule("PG005 accepts env indirection", "PG005", """
            on: push
            jobs:
              deploy:
                steps:
                  - env:
                      DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}
                    run: ./deploy.sh
            """);

        ExpectNoRule("PG005 accepts secret written to a file", "PG005", """
            on: push
            jobs:
              deploy:
                steps:
                  - run: echo "${{ secrets.SIGNING_KEY }}" | base64 -d > key.pem
            """);

        ExpectNoRule("PG005 ignores non-secret context", "PG005", """
            on: push
            jobs:
              build:
                steps:
                  - run: echo "SHA ${{ github.sha }}"
            """);

        ExpectNoRule("PG005 ignores commented-out echo", "PG005", """
            on: push
            jobs:
              build:
                steps:
                  - run: |
                      # echo "${{ secrets.DEPLOY_KEY }}"
                      dotnet build
            """);
    }

    /// <summary>
    /// PG006: remote scripts piped or substituted into an interpreter are
    /// flagged; verified downloads, non-executing pipes, and plain assignments
    /// are not.
    /// </summary>
    private static void TestRemoteScriptExecutionRule()
    {
        ExpectRule("PG006 flags curl piped to bash", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: curl -fsSL https://example.com/install.sh | bash
            """);

        ExpectRule("PG006 flags wget piped to sudo sh", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: wget -qO- https://example.com/install.sh | sudo -E sh -s --
            """);

        ExpectRule("PG006 flags bash process substitution", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: bash <(curl -fsSL https://example.com/install.sh)
            """);

        ExpectRule("PG006 flags sh -c command substitution", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: sh -c "$(curl -fsSL https://example.com/install.sh)"
            """);

        ExpectRule("PG006 flags PowerShell irm piped to iex", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: irm https://example.com/install.ps1 | iex
            """);

        ExpectRule("PG006 flags PowerShell iex of a download", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: iex (Invoke-RestMethod https://example.com/install.ps1)
            """);

        ExpectRule("PG006 flags curl piped to bash inside a block", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: |
                      dotnet --info
                      curl -fsSL https://example.com/install.sh | bash
            """);

        ExpectNoRule("PG006 accepts checksum-verified download", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: |
                      curl -fsSLo install.sh https://example.com/install.sh
                      echo "<published-sha256>  install.sh" | sha256sum -c -
                      bash install.sh
            """);

        ExpectNoRule("PG006 ignores curl piped to tar", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: curl -fsSL https://example.com/tool.tar.gz | tar xz
            """);

        ExpectNoRule("PG006 ignores command substitution assignment", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: VERSION=$(curl -fsSL https://example.com/version.txt)
            """);

        ExpectNoRule("PG006 ignores logical-or fallback", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: curl -fsSL https://example.com/ping || bash ./fallback.sh
            """);

        ExpectNoRule("PG006 ignores commented-out pipe", "PG006", """
            on: push
            jobs:
              build:
                steps:
                  - run: |
                      # curl -fsSL https://example.com/install.sh | bash
                      dotnet build
            """);
    }

    /// <summary>
    /// PG007: checkout steps that leave persist-credentials at its default or
    /// set it to true are flagged; persist-credentials: false and jobs that
    /// push with git are not.
    /// </summary>
    private static void TestCheckoutCredentialsRule()
    {
        ExpectRule("PG007 flags checkout without persist-credentials", "PG007", """
            on: push
            jobs:
              build:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                  - run: dotnet build
            """);

        ExpectRule("PG007 flags explicit persist-credentials true", "PG007", """
            on: push
            jobs:
              build:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                    with:
                      persist-credentials: true
            """);

        ExpectRule("PG007 flags checkout on a named step", "PG007", """
            on: push
            jobs:
              build:
                steps:
                  - name: Get code
                    uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
            """);

        ExpectRule("PG007 is not satisfied by another step's setting", "PG007", """
            on: push
            jobs:
              build:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                    with:
                      path: other
                      persist-credentials: false
            """);

        ExpectNoRule("PG007 accepts persist-credentials false", "PG007", """
            on: push
            jobs:
              build:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                    with:
                      persist-credentials: false
                  - run: dotnet build
            """);

        ExpectNoRule("PG007 allows credentials in a job that pushes", "PG007", """
            on: push
            jobs:
              release:
                steps:
                  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                  - run: |
                      git tag v1
                      git push origin v1
            """);

        ExpectNoRule("PG007 ignores other actions", "PG007", """
            on: push
            jobs:
              build:
                steps:
                  - uses: actions/setup-dotnet@11bd71901bbe5b1630ceea73d27597364c9af683
                    with:
                      dotnet-version: "8.0.x"
            """);
    }

    /// <summary>
    /// PG008: id-token: write at workflow level, or on a job with no
    /// environment, is flagged; a job bound to an environment is not.
    /// </summary>
    private static void TestBroadOidcRule()
    {
        ExpectRule("PG008 flags job without environment", "PG008", """
            on: push
            jobs:
              deploy:
                runs-on: ubuntu-latest
                permissions:
                  contents: read
                  id-token: write
                steps:
                  - run: ./deploy.sh
            """);

        ExpectRule("PG008 flags workflow-level id-token", "PG008", """
            on: push
            permissions:
              contents: read
              id-token: write
            jobs:
              deploy:
                runs-on: ubuntu-latest
                environment: production
                steps:
                  - run: ./deploy.sh
            """);

        ExpectRule("PG008 flags the job lacking an environment among several", "PG008", """
            on: push
            jobs:
              staging:
                runs-on: ubuntu-latest
                environment: staging
                permissions:
                  id-token: write
                steps:
                  - run: ./deploy.sh
              preview:
                runs-on: ubuntu-latest
                permissions:
                  id-token: write
                steps:
                  - run: ./deploy.sh
            """);

        ExpectNoRule("PG008 accepts job with environment", "PG008", """
            on: push
            jobs:
              deploy:
                runs-on: ubuntu-latest
                environment: production
                permissions:
                  contents: read
                  id-token: write
                steps:
                  - run: ./deploy.sh
            """);

        ExpectNoRule("PG008 accepts environment given as a mapping", "PG008", """
            on: push
            jobs:
              deploy:
                runs-on: ubuntu-latest
                environment:
                  name: production
                  url: https://example.com
                permissions:
                  id-token: write
                steps:
                  - run: ./deploy.sh
            """);

        ExpectNoRule("PG008 ignores other write scopes", "PG008", """
            on: push
            jobs:
              release:
                runs-on: ubuntu-latest
                permissions:
                  contents: write
                steps:
                  - run: dotnet publish
            """);
    }

    /// <summary>
    /// PG009: self-hosted runners in workflows that outside contributors can
    /// trigger are flagged; GitHub-hosted runners and push-only triggers are not.
    /// </summary>
    private static void TestSelfHostedRunnerRule()
    {
        ExpectRule("PG009 flags self-hosted on pull_request", "PG009", """
            on: pull_request
            jobs:
              build:
                runs-on: self-hosted
                steps:
                  - run: ./build.sh
            """);

        ExpectRule("PG009 flags self-hosted label list", "PG009", """
            on:
              pull_request:
                branches: [main]
            jobs:
              build:
                runs-on: [self-hosted, linux, x64]
                steps:
                  - run: ./build.sh
            """);

        ExpectRule("PG009 flags self-hosted block list under pull_request_target", "PG009", """
            on: pull_request_target
            jobs:
              build:
                runs-on:
                  - self-hosted
                  - linux
                steps:
                  - run: ./build.sh
            """);

        ExpectRule("PG009 flags self-hosted on issue_comment", "PG009", """
            on:
              issue_comment:
                types: [created]
            jobs:
              build:
                runs-on: self-hosted
                steps:
                  - run: ./build.sh
            """);

        ExpectRule("PG009 flags self-hosted in a trigger list", "PG009", """
            on: [push, pull_request]
            jobs:
              build:
                runs-on: self-hosted
                steps:
                  - run: ./build.sh
            """);

        ExpectNoRule("PG009 accepts self-hosted on push only", "PG009", """
            on:
              push:
                branches: [main]
            jobs:
              build:
                runs-on: self-hosted
                steps:
                  - run: ./build.sh
            """);

        ExpectNoRule("PG009 accepts GitHub-hosted runner on pull_request", "PG009", """
            on: pull_request
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: ./build.sh
            """);

        ExpectNoRule("PG009 ignores trigger names in comments", "PG009", """
            on: push # not pull_request
            jobs:
              build:
                runs-on: self-hosted
                steps:
                  - run: ./build.sh
            """);

        ExpectNoRule("PG009 only inspects runs-on, not script text", "PG009", """
            on: pull_request
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - run: echo self-hosted
            """);
    }

    /// <summary>
    /// PG010: container, service, and docker:// images that use :latest or no
    /// tag are flagged; explicit tags, digests, registry ports with a tag, and
    /// unrelated "image:" inputs are not.
    /// </summary>
    private static void TestUnpinnedContainerRule()
    {
        ExpectRule("PG010 flags container image :latest", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                container:
                  image: node:latest
                steps:
                  - run: npm test
            """);

        ExpectRule("PG010 flags scalar container without a tag", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                container: node
                steps:
                  - run: npm test
            """);

        ExpectRule("PG010 flags service image without a tag", "PG010", """
            on: push
            jobs:
              test:
                runs-on: ubuntu-latest
                services:
                  db:
                    image: postgres
                steps:
                  - run: dotnet test
            """);

        ExpectRule("PG010 flags docker:// action :latest", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: docker://alpine:latest
            """);

        ExpectRule("PG010 flags untagged image on a registry with a port", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                container:
                  image: localhost:5000/tools/builder
                steps:
                  - run: make
            """);

        ExpectNoRule("PG010 accepts explicit tag", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                container:
                  image: node:20.11.1-bookworm-slim
                steps:
                  - run: npm test
            """);

        ExpectNoRule("PG010 accepts digest pin", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                container: node@sha256:0000000000000000000000000000000000000000000000000000000000000000
                steps:
                  - run: npm test
            """);

        ExpectNoRule("PG010 accepts registry port with a tag", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                container:
                  image: localhost:5000/tools/builder:1.4.2
                steps:
                  - run: make
            """);

        ExpectNoRule("PG010 ignores image input of an unrelated step", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                steps:
                  - uses: some/action@11bd71901bbe5b1630ceea73d27597364c9af683
                    with:
                      image: latest-build-output
            """);

        ExpectNoRule("PG010 ignores expression-based image", "PG010", """
            on: push
            jobs:
              build:
                runs-on: ubuntu-latest
                container:
                  image: ${{ matrix.image }}
                steps:
                  - run: make
            """);
    }

    /// <summary>
    /// Workflow files are untrusted input: very long lines built from the
    /// tokens the rules search for must scan in bounded time and without
    /// throwing, so a hostile pull request cannot hang the scan.
    /// </summary>
    private static void TestHostileLongLines()
    {
        string[] hostileLines =
        {
            "      - run: " + string.Concat(Enumerable.Repeat("${{", 50_000)),
            "      - run: " + string.Concat(Enumerable.Repeat("echo ${{ secrets.X }} ", 10_000)),
            "      - run: " + string.Concat(Enumerable.Repeat("curl | ", 20_000)),
            "      - run: " + string.Concat(Enumerable.Repeat("$(curl ", 20_000)),
            "      - run: " + string.Concat(Enumerable.Repeat("<(curl ", 20_000)),
            "      - uses: " + string.Concat(Enumerable.Repeat("docker://a:", 20_000)),
            "                  " + new string(' ', 100_000) + "x"
        };

        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        bool completed = true;
        try
        {
            foreach (string hostile in hostileLines)
            {
                string workflow = "on: pull_request\njobs:\n  build:\n    runs-on: self-hosted\n    steps:\n" + hostile + "\n";
                Scanner.CreateDefault().ScanText("hostile.yml", workflow);
            }
        }
        catch (Exception)
        {
            completed = false; // Any exception means the rules are not robust to hostile input.
        }

        stopwatch.Stop();
        // Generous bound: linear scans finish in well under a second; a quadratic one would not.
        Report("Hostile long lines scan in bounded time", completed && stopwatch.Elapsed < TimeSpan.FromSeconds(10));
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
