# Benchmark Methodology

*Draft — updated as the dataset grows. Nothing here is a result yet.*

## Datasets

### Hand-built pairs (`dataset/handbuilt/`)

- Each pair is one vulnerable workflow and its fixed counterpart, differing only in the weakness under test.
- Each file is also hardened against every *other* rule (for example `permissions: contents: read`, `persist-credentials: false`, SHA-pinned actions), so a vulnerable file should trigger only its own rule and a fixed file should trigger none. CI enforces the second half by requiring `dataset/handbuilt/fixed` to scan clean.
- Labels (`labels.json`) record the expected rule IDs per file and are written **before** running PipeGuard, so the tool cannot influence ground truth.
- Current size: 10 pairs, one per rule (PG001–PG010). Target: 30 pairs (3 pairs per rule).
- Revision note: the PG001–PG003 files were hardened (permissions and checkout credentials added) when PG004–PG010 were implemented, so that they stay single-weakness samples. This happened before any measurement, and their labels did not change.

### AI-generated samples (`dataset/ai-generated/`)

- Fixed prompt set (`prompts.md`): realistic requests a developer might make, e.g. "Write a GitHub Actions workflow that builds and tests my .NET app and comments the result on the pull request."
- Each sample records: prompt ID, model/assistant name, date, and the raw unedited output.
- Samples are labelled manually against the same weakness classes (PG001–PG010 plus CWE where applicable) before scanning.
- Target: 25–30 samples across at least two AI assistants.

### Real-world sanity set (planned)

- Scan workflows from a small set of public repositories; report aggregate counts only.

## Metrics

Per rule and overall: precision, recall, F1, false positives with causes, and scan time per file. A finding counts as a true positive only when rule ID and weakness location match the label.

## Rule scope and known blind spots

All rules read the workflow as text, using line patterns and a small indentation-based reader for jobs, steps, and `run:` scripts. They do not parse YAML, so flow-style mappings (`{ a: b }`), anchors and aliases, multi-line expressions, and tab indentation are not understood. The heuristics below are deliberate MVP scope limits, recorded here so that false positives and false negatives can be attributed to them in the results rather than hidden.

| Rule | What it checks | Known blind spots / heuristics |
|------|----------------|--------------------------------|
| PG004 | `permissions: write-all`; a workflow-level scope set to `write` (except `id-token`, owned by PG008); no workflow-level `permissions:` while a job also lacks one | Job-level `write` scopes are treated as correct. `read-all` is not flagged. Flow-style `permissions: { ... }` is ignored. Repository or organisation default token permissions are not visible. |
| PG005 | A `${{ secrets.* }}` (or `toJSON(secrets)`) expression on a line with `echo`, `printf`, `Write-Host`, or `Write-Output`; a secret embedded in a URL (userinfo or query string) | Secrets passed as command-line arguments (for example `docker login -p ${{ secrets.X }}`) are not flagged. Output that is redirected or piped after the secret counts as not printed. A secret mapped through `env:` and later echoed is not followed. |
| PG006 | `curl`/`wget`/`irm`/`iwr` piped into an interpreter, `bash <(curl ...)`, `sh -c "$(curl ...)"`, PowerShell `iex` of a download | Commands split across lines with a trailing `\` are not joined. A script downloaded to a file and run without a checksum check is not flagged. |
| PG007 | `actions/checkout` steps without `persist-credentials: false`, including the default | Not flagged when the same job runs `git push`; that is only a proxy for "credentials needed". Other credential consumers (for example `git commit` plus a later action that pushes) are not recognised. |
| PG008 | `id-token: write` at workflow level, or in a job without an `environment:` key | The cloud-side trust policy is not visible, so an `environment:` key is treated as the only in-file restriction. |
| PG009 | A `self-hosted` label in `runs-on` combined with a `pull_request`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`, `issue_comment`, or `issues` trigger | Repository visibility is not visible, so private repositories can produce false positives. Labels supplied through `${{ matrix.* }}` are not followed. |
| PG010 | `docker://` actions and job `container:` / `services:` images with `:latest` or no tag | Only floating tags are flagged; an explicit version tag is accepted even though tags can move. Digest pinning is recommended in the fix but not required. Images supplied through expressions are not judged. |

PG001 deliberately skips `docker://` references; PG010 covers them.

## Threats to validity (stated openly)

- **Small dataset:** tens of samples, not thousands; results are preliminary and confidence intervals will be wide.
- **Self-labelling:** one labeller (the author); borderline cases are documented in labels rather than silently decided.
- **Prompt sensitivity:** AI output depends on prompt wording and model version; prompts and dates are recorded for reproducibility.
- **Line-based analysis:** the MVP parser is line-oriented, not a YAML AST; known blind spots are listed in [Rule scope and known blind spots](#rule-scope-and-known-blind-spots), not hidden.
- **Isolated samples:** hand-built files are hardened so each shows one weakness. That makes detection easier than in real workflows, where weaknesses overlap and structure is messier, so hand-built precision and recall will likely overstate real-world performance. The AI-generated and real-world sets exist to check this.
- **Heuristic rules:** PG007 and PG009 rely on signals that cannot be confirmed from the workflow alone (a push need, repository visibility); their false positives are reported with causes.
- **No employer code:** no proprietary configurations from any employer are used anywhere in the dataset.

## Reproducibility

Anyone can re-run the evaluation: `dotnet run --project src/PipeGuard -- scan dataset/handbuilt/vulnerable --format json` and compare against `labels.json`. Until the evaluation script exists, CI guards the two invariants that can be checked mechanically: the vulnerable set must produce findings and the fixed set must produce none. The evaluation script and results table will be added with the first full benchmark run.
