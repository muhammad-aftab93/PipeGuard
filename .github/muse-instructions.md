# Copilot Instructions — PipeGuard

PipeGuard is a DevSecOps research tool (.NET 8) that audits GitHub Actions
workflows for security weaknesses, plus a labelled benchmark dataset. It is
also research evidence for graduate study applications, so code quality and
honesty of claims matter as much as functionality. Read `PLAN.md` for scope
and `docs/methodology.md` for dataset rules before making changes.

## Commenting rules (mandatory)

- **Every method must have a comment.** Each method — including constructors,
  private helpers, test methods, and `Main` — gets an XML documentation
  comment (`/// <summary>`, plus `<param>`/`<returns>` where applicable)
  explaining what it does and why, not just restating its name.
- Every class, interface, enum, and public property also gets an XML doc
  comment. Rule classes must cite the weakness reference (GitHub hardening
  guidance and/or CWE) in their summary.
- Add short inline comments for non-obvious logic: regex intent, security
  reasoning, edge cases, and why a case is deliberately ignored.
- If you add or change a method without its comment, the change is incomplete.

## Code conventions

- C# / .NET 8, nullable reference types enabled, implicit usings enabled.
- No external NuGet dependencies in the MVP. Line-based YAML analysis is a
  deliberate choice (see `WorkflowDocument`); do not add a YAML parser
  without updating `PLAN.md` and `docs/methodology.md`.
- One rule per file under `src/PipeGuard.Core/Rules/`, implementing `IRule`.
  Rule IDs (`PG001`, `PG002`, ...) are stable and never reused.
- Every finding must include a concrete, actionable `Fix` a developer can
  apply directly — never just "fix this".
- Severity must be justified by exploitability, not by how easy the rule is
  to detect.

## Testing rules

- Every new or changed rule needs vulnerable **and** fixed snippet tests in
  `tests/PipeGuard.Tests/Program.cs` (rule fires on the vulnerable snippet,
  stays silent on the fixed one).
- Run `dotnet run --project tests/PipeGuard.Tests` before considering any
  change done; it must exit 0.
- Dataset labels in `dataset/handbuilt/labels.json` are ground truth written
  before running the tool. Never edit labels to match tool output — fix the
  rule, or document the disagreement in `docs/methodology.md`.

## Honesty and safety rules

- Never invent benchmark numbers, precision/recall figures, or results.
  Unmeasured things are labelled "planned" or "preliminary".
- Never add proprietary or employer code/configurations to the dataset.
- AI-generated samples must record prompt, model, and date, unedited.
- Do not claim skills, certifications, or results the author does not have in
  README or docs.
- Keep the README status table accurate: a rule is "Implemented" only when
  its code and tests exist and pass.
