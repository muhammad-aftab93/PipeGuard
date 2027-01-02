# DevSecOps GitHub MVP Plan — CI/CD Auditor + AI-Generated Code Benchmark

Chosen by Muhammad 2026-12-29. Purpose: publication substitute / research evidence for funded PhD (Canada Fall 2028 primary) and thesis MSc supervisor outreach. Nothing sent to any supervisor.

Progress 2026-12-30: public GitHub repo created; README + research pitch drafted; rules PG001–PG003 implemented with tests; first hand-built dataset pairs (PG001–PG003) and AI prompt set added; Copilot instructions require a comment on every method.

Progress 2027-01-02: rules PG004–PG010 implemented with tests, so all ten MVP rules exist; a shared indentation-based structure helper (jobs, steps, `run:` scripts) added to the core library; hand-built dataset expanded to the planned 30 vulnerable/fixed pairs (three per rule, 60 files), with labels written before running the tool; three vulnerable files are documented cases the current rules miss; CI workflow runs the tests and scans the dataset. No benchmark numbers yet.

## One-sentence research pitch
How often do AI assistants generate insecure CI/CD configurations and application code, and can a lightweight static auditor detect and explain those weaknesses with low false positives?

Working name: **PipeGuard** (check name availability before publishing; alternatives: PipelineSentinel, CIShield).

## Why this fits Muhammad
- Direct extension of Tampere thesis: "Security Automation in DevOps: Detection and Mitigation of Vulnerabilities in DevOps Pipeline" (2025).
- Uses real strengths: .NET/C#, Azure DevOps/GitHub Actions, secure programming. No React, no claimed Python/ML expertise.
- Produces the three things a supervisor wants: a tool, a dataset, and measured results.

## MVP scope (keep narrow — finish beats breadth)
In scope:
- GitHub Actions workflows only (Azure DevOps = v0.2, after MVP).
- .NET CLI: `pipeguard scan <path>` → console + JSON + Markdown report, exit code for CI use.
- 10 detection rules (below), each with severity, explanation, and a concrete fix snippet.
- Benchmark dataset: labelled vulnerable/safe workflow pairs + AI-generated samples with recorded prompt, model, and date.
- Results page: precision / recall / F1 per rule, false positives, scan time.

Out of scope for MVP: web UI, auto-fix PRs, Azure DevOps, GitLab, ML models, scanning application code beyond the benchmark samples.

## The 10 rules
1. Unpinned third-party action (tag/branch instead of full commit SHA).
2. `pull_request_target` combined with checkout of PR head code.
3. Script injection: untrusted `${{ github.event.* }}` input inside `run:`.
4. Missing or excessive `permissions:` (e.g. `write-all`, broad `contents: write`).
5. Secret printed or passed unsafely in `run:` (echo of secrets, secret in URL).
6. `curl | bash` / downloading and executing remote scripts without checksum.
7. `actions/checkout` with `persist-credentials: true` where not needed.
8. Broad OIDC: `id-token: write` without environment/branch restriction.
9. Self-hosted runner use in a public-repo workflow pattern.
10. Unpinned container image / `uses: docker://...:latest`.

Each rule maps to a CWE or GitHub security-hardening reference where one exists.

## Dataset design (the research part)
- **Hand-built set:** 30 vulnerable + 30 fixed workflow files (pairs), each labelled by rule. Ground truth written before running the tool.
- **AI-generated set:** 25–30 prompts ("Write a GitHub Actions workflow that…", "Write C# code that…") run through 2 AI assistants; save prompt, model name, date, and raw output. Label weaknesses manually against the same rules/CWEs.
- **Real-world sanity set (optional, week 5):** scan 20 public repos' workflows; report counts only, no naming/shaming without care.
- Honesty rules: label dataset as preliminary/small; report false positives openly; no employer (Glaston) code, configs, or IP anywhere.

## Differentiation (professors will ask)
Existing tools (zizmor, actionlint, poutine, CodeQL) already lint workflows. PipeGuard's angle is not "another linter" — it is the **benchmark**: measured evidence on how AI-generated pipelines/code fail, plus fix explanations aimed at developers. State this in the README.

## Repo structure
```
pipeguard/
  README.md            # research-style: problem, method, results table, demo
  src/PipeGuard/       # .NET CLI + rules engine
  tests/               # one test per rule: vulnerable detected, fixed passes
  dataset/
    handbuilt/         # vulnerable/ + fixed/ pairs with labels.json
    ai-generated/      # prompts.md, samples/, labels.json
  docs/
    methodology.md     # how dataset was built and labelled (threats to validity)
    results.md         # precision/recall/F1 tables, FP analysis, scan time
    research-pitch.md  # 1-page PhD pitch derived from findings
  .github/workflows/   # PipeGuard scans itself (dogfooding badge)
  LICENSE              # MIT or Apache-2.0
  CITATION.cff
```

## 6-week plan (4–6 hrs/week)
- **Week 1:** Repo, CLI skeleton, YAML parsing, report format, rules 1–3 + tests.
- **Week 2:** Rules 4–7 + tests; hand-built dataset pairs started (15 pairs).
- **Week 3:** Rules 8–10; finish 30 hand-built pairs; first precision/recall run.
- **Week 4:** AI-generated set: write prompts, generate samples, label them.
- **Week 5:** Run full benchmark; results.md with tables + false-positive analysis; optional public-repo scan.
- **Week 6:** README polish, demo screenshot/GIF, release v0.1.0, 2-page evidence PDF + 1-page research pitch for supervisors.

## Definition of done (MVP)
- [ ] `pipeguard scan` works on a sample repo and produces a readable report.
- [x] 10 rules, each with a passing vulnerable/fixed test pair.
- [ ] Dataset published with labels and methodology (hand-built set done; AI-generated set pending).
- [ ] Results table with real measured numbers (no invented metrics).
- [ ] README a professor can understand in 3 minutes: problem → method → results → future PhD directions.
- [ ] Evidence pack ready to attach/link in supervisor outreach (nothing sent without Muhammad's approval of exact text).

## How it gets used
- Supervisor outreach (Canada first, e.g. Manitoba/Saskatchewan/Alberta shortlist): one line + link + results headline, alongside thesis summary.
- Fallback value: strengthens thesis-MSc applications and senior-engineer job profile even if PhD route changes.
- Possible extension later: workshop/poster submission from benchmark findings (only low-cost/remote venues; SecDev declined 2026-12-28, do not re-pitch).

## Risks
- Small, self-labelled dataset → call it preliminary; methodology doc states limits.
- Tool overlap with zizmor etc. → benchmark angle is the contribution.
- Time: cap 4–6 hrs/week so job search, IELTS, and savings plan are not crowded out.
