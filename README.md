# PipeGuard

**How often do AI assistants generate insecure CI/CD configurations — and can a lightweight auditor detect and explain those weaknesses with low false positives?**

PipeGuard is a small DevSecOps research tool plus benchmark dataset. It audits GitHub Actions workflows for known pipeline-security weaknesses and measures how those weaknesses appear in hand-written versus AI-generated configurations.

> Status: early MVP (v0.1 in progress). All ten rules (PG001–PG010) are implemented with tests, and the hand-built dataset has three vulnerable/fixed pairs per rule (30 pairs, 60 files). The AI-generated set and the full benchmark are still planned — see [PLAN.md](PLAN.md). No benchmark results are claimed yet.

## Why

CI/CD pipelines hold the keys to production: source code, signing keys, cloud credentials. A single insecure workflow — an unpinned third-party action, a `pull_request_target` checkout of fork code, untrusted text interpolated into a shell script — can hand those keys to an attacker. Developers increasingly ask AI assistants to write these workflows, which raises a measurable question: **do AI-generated pipelines repeat the same known weaknesses, and how reliably can static rules catch them?**

This project extends my Tampere University master's thesis, *Security Automation in DevOps: Detection and Mitigation of Vulnerabilities in DevOps Pipeline* (2025), from literature and case analysis into a tool plus a labelled dataset with measured detection quality.

Existing linters (zizmor, actionlint, poutine, CodeQL) already check workflows. PipeGuard's contribution is not another linter — it is the **benchmark**: labelled vulnerable/fixed workflow pairs and AI-generated samples with recorded prompts, used to measure precision, recall, and false positives per weakness class, with fix explanations aimed at developers.

## Rules

| ID | Weakness | Severity | Status |
|----|----------|----------|--------|
| PG001 | Third-party action not pinned to a full commit SHA | High | ✅ Implemented |
| PG002 | `pull_request_target` referencing untrusted PR head code ("pwn request") | Critical | ✅ Implemented |
| PG003 | Script injection: untrusted event data interpolated into `run:` | High | ✅ Implemented |
| PG004 | Missing or excessive `permissions:` (`write-all`, workflow-level write scopes, no `permissions:` at all) | High / Medium | ✅ Implemented |
| PG005 | Secret printed to the log or embedded in a URL in `run:` | High | ✅ Implemented |
| PG006 | `curl \| bash` remote script execution without checksum | High | ✅ Implemented |
| PG007 | `actions/checkout` without `persist-credentials: false` (unless the job pushes with git) | Medium | ✅ Implemented |
| PG008 | Broad OIDC `id-token: write` (workflow level, or a job without `environment:`) | Medium | ✅ Implemented |
| PG009 | Self-hosted runner in a workflow outside contributors can trigger (heuristic) | High | ✅ Implemented |
| PG010 | Container image with a floating tag (`:latest` or no tag) | Medium | ✅ Implemented |

Detection is line-based and heuristic; what each rule does and does not see is documented in [docs/methodology.md](docs/methodology.md#rule-scope-and-known-blind-spots).

## Usage

Requires the .NET 8 SDK.

```bash
# Scan a repository (uses .github/workflows when present)
dotnet run --project src/PipeGuard -- scan .

# Scan one workflow file, JSON output for tooling
dotnet run --project src/PipeGuard -- scan .github/workflows/ci.yml --format json
```

Example output:

```text
PG001 [High] .github/workflows/ci.yml:12 - Action 'actions/checkout@v4' is not pinned to a full commit SHA; ...
    Fix: Pin the action to a full 40-character commit SHA, ...
PG003 [High] .github/workflows/ci.yml:18 - Untrusted event data is interpolated directly into a run: script; ...
    Fix: Pass the value through an environment variable instead: ...

PipeGuard: 2 finding(s).
```

Exit codes: `0` no findings, `1` findings reported (CI can fail the job), `2` usage error.

## Tests

```bash
dotnet run --project tests/PipeGuard.Tests
```

Every rule has vulnerable/fixed snippet tests, plus a test that feeds hostile long lines to every rule to check scans stay fast on untrusted input; the runner exits non-zero on any failure. CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the same command on every push and pull request, and also scans the hand-built dataset: the vulnerable set must report findings (exit 1) and the fixed set must be clean (exit 0).

## Dataset

- `dataset/handbuilt/` — vulnerable/fixed workflow pairs with labels (`labels.json`), ground truth written before running the tool. Currently 30 pairs (60 files), three per rule (PG001–PG010); each file isolates exactly one weakness, and three vulnerable files are labelled cases the current rules are known to miss (see [Known disagreements](docs/methodology.md#known-disagreements-between-labels-and-tool)).
- `dataset/ai-generated/` — AI-generated workflow/code samples with the exact prompt, model, and date recorded per sample. Collection in progress; see [docs/methodology.md](docs/methodology.md).

The dataset is preliminary and small by design; methodology and threats to validity are documented openly rather than hidden.

## Project layout

```text
src/PipeGuard.Core/   rules engine (PG001–PG010), workflow structure helpers, scanner, findings model
src/PipeGuard/        command-line interface
tests/                dependency-free test runner
dataset/              labelled benchmark data
docs/                 methodology, research pitch
PLAN.md               full MVP plan and roadmap
```

## Roadmap

See [PLAN.md](PLAN.md). Ten rules and 30 hand-built vulnerable/fixed pairs are in place; next are 25–30 labelled AI-generated samples, precision/recall/F1 results, then Azure DevOps support in v0.2.

## Author

Muhammad Aftab Hameed — Senior Software Engineer (.NET/Azure, industrial automation), MS Information Security, Tampere University. Research interest: software and systems security, DevSecOps, and the security of AI-generated code and configurations.

## License

[MIT](LICENSE)
