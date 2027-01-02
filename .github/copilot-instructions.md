# PipeGuard — Copilot Instructions

PipeGuard is a .NET 8 DevSecOps research tool that audits GitHub Actions workflows, plus a labelled benchmark dataset. It doubles as research evidence for graduate applications, so honesty of claims and code quality matter as much as features. Scope and roadmap: [PLAN.md](../PLAN.md). Dataset rules: [docs/methodology.md](../docs/methodology.md). Usage: [README.md](../README.md).

## Architecture

```text
src/PipeGuard.Core/   library: Scanner, WorkflowDocument, WorkflowStructure (internal), IRule, Finding, Severity, Rules/*
src/PipeGuard/        CLI (assembly "pipeguard"); only parses args and prints reports
tests/PipeGuard.Tests dependency-free console test runner; references Core only
dataset/              handbuilt/ (vulnerable + fixed pairs + labels.json), ai-generated/
```

Data flow: path → `Scanner.FindWorkflowFiles` → `WorkflowDocument` (raw lines, CRLF normalised) → every `IRule.Evaluate` (lazy `IEnumerable<Finding>`) → `Scanner` sorts by line, then rule ID → CLI prints text or JSON → exit code (0 clean, 1 findings, 2 usage error; CI depends on this contract).

- Rules are stateless and independent. Two rules may flag the same line (e.g. PG002 and PG003 on `github.head_ref`); that is intended, since the benchmark counts per rule ID. Ownership splits avoid double reports elsewhere: PG001 skips `docker://` (PG010 owns it) and PG004 skips `id-token` (PG008 owns it).
- `Scanner.CreateDefault()` is the only rule registration point.
- Analysis is line-based by design (no YAML parser). Line numbers in findings are 1-based; `WorkflowDocument.Lines` is 0-based.
- Rules that need jobs, steps, child keys, `run:` script lines, or `${{ }}` expressions use `WorkflowStructure` (indentation-based, block-style YAML only) rather than re-implementing indentation scanning.
- Directory scans prefer `.github/workflows` when it exists, otherwise all `*.yml`/`*.yaml` below the path.

## Build and test

There is no solution file; build per project.

```bash
dotnet run --project tests/PipeGuard.Tests                       # must exit 0
dotnet run --project src/PipeGuard -- scan <path> [--format text|json]
```

After rule or dataset changes, also scan `dataset/handbuilt/vulnerable` (each file must match `labels.json`, except the files listed under Known disagreements in `docs/methodology.md`) and `dataset/handbuilt/fixed` (must be clean). CI (`.github/workflows/ci.yml`) runs the tests and these two scans: vulnerable must exit 1, fixed must exit 0.

## Adding a rule

1. `src/PipeGuard.Core/Rules/<Name>Rule.cs`: `sealed class` implementing `IRule`, next unused ID (`PG011`…, never reused), summary cites the GitHub hardening guidance and/or CWE. Use `[GeneratedRegex]` (`partial class`) for regexes.
2. Register it in `Scanner.CreateDefault()` and update that method's doc comment.
3. Add `Test<Name>Rule()` in `tests/PipeGuard.Tests/Program.cs` with `ExpectRule` (vulnerable) and `ExpectNoRule` (fixed) cases, and call it from `Main`.
4. Add three `pgNNN-<slug>.yml` pairs (canonical form, alternate syntax, harder or look-alike variant, as for PG001–PG010) to `dataset/handbuilt/vulnerable` and `fixed`, and write the `labels.json` entries **before** running the tool. Follow the sample rules below.
5. Flip the rule's status in the README table only once code and tests exist and pass, and record its heuristics and blind spots in `docs/methodology.md`.

## Dataset samples

- Harden every file against every other rule (least-privilege `permissions:`, `persist-credentials: false`, SHA-pinned actions) so a vulnerable file triggers only its own rule and a fixed file triggers none; the CI dataset scan and the benchmark's false-positive count depend on it.
- Labels are ground truth about the weakness, not about tool output. A labelled weakness the rules miss stays labelled and is listed under Known disagreements in `docs/methodology.md`; never relabel or drop a sample to go green.
- Samples must be valid YAML (GitHub rejects invalid files; for example an unquoted `: ` inside a plain `run:` value). Check new files with a YAML parser.
- Third-party names use the fictional `example-org` / `example.com`. Only the `actions/checkout` SHA `11bd71901bbe5b1630ceea73d27597364c9af683` is real; other SHAs and digests are placeholders.

## Commenting rules (mandatory)

- Every method, including constructors, private helpers, test methods, and `Main`, gets an XML doc comment (`<summary>`, plus `<param>`/`<returns>` where applicable) explaining what and why, not restating the name.
- Every class, interface, enum, and public property gets an XML doc comment.
- Add short inline comments for non-obvious logic: regex intent, security reasoning, edge cases, why a case is deliberately ignored.
- A method added or changed without its comment is incomplete. `PipeGuard.Core.csproj` suppresses CS1591, so the compiler will not catch missing comments; check manually.

## Code conventions

- Nullable reference types and implicit usings are enabled. No external NuGet packages in the MVP; adding a YAML parser requires updating `PLAN.md` and `docs/methodology.md` first.
- One rule per file. Every `Finding` carries a concrete `Fix` a developer can apply directly, never just "fix this".
- Severity reflects exploitability, not detection ease.
- Keep `Finding.ToDisplayLine()` format stable; tests and CI logs may parse it.
- Keep CLI output ASCII; the `✔` in `PrintTextReport` renders as garbage on default Windows consoles.
- Scanned workflow content is untrusted input: read it as text only; never execute it or fetch referenced actions.
- Keep every scan linear in line length and file size: avoid adjacent overlapping quantifiers such as `\s*-?\s*` (quadratic backtracking on long whitespace runs; write `\s*(?:-\s*)?`), and avoid per-match rescans of a whole job or file. `TestHostileLongLines` in the test runner guards this.
- Vulnerable dataset files live only under `dataset/`, never under `.github/workflows/`, where they would run as real workflows.

## Testing rules

- Every new or changed rule needs vulnerable and fixed snippet tests; use raw string literals as in the existing tests.
- Keep the dependency-free runner; do not migrate to xUnit unless asked (planned in `PLAN.md`).
- Never edit `labels.json` to match tool output. Fix the rule, or document the disagreement in `docs/methodology.md`.

## Honesty and safety rules

- Never invent benchmark numbers, precision/recall figures, or results; unmeasured items are "planned" or "preliminary".
- Verify claims against the repo before writing them (rule status, CI, dataset size); do not describe something as existing until it does.
- Never add employer or proprietary code or configurations to the dataset.
- AI-generated samples are stored unedited with prompt, model, and date recorded.
- Do not claim skills, certifications, or results the author does not have in README or docs.
- Out of scope for the MVP: web UI, auto-fix PRs, Azure DevOps/GitLab, ML models, scanning application code beyond benchmark samples.
