# Benchmark Methodology

*Draft — updated as the dataset grows. Nothing here is a result yet.*

## Datasets

### Hand-built pairs (`dataset/handbuilt/`)

- Each pair is one vulnerable workflow and its fixed counterpart, differing only in the weakness under test.
- Each file is also hardened against every *other* rule (for example `permissions: contents: read`, `persist-credentials: false`, SHA-pinned actions), so a vulnerable file should trigger only its own rule and a fixed file should trigger none. CI enforces the second half by requiring `dataset/handbuilt/fixed` to scan clean.
- Labels (`labels.json`) record the weaknesses actually present in each file, as ground truth about the workflow rather than about what the tool can see. They are written **before** running PipeGuard, so the tool cannot influence ground truth, and they are never edited to match tool output.
- Current size: 30 pairs (60 files), three per rule (PG001–PG010), which is the planned hand-built target. Small by design; see the threats below.
- The three pairs of a rule cover different ground: pair 1 is the canonical form; pair 2 is a different syntactic form of the same weakness (for example a branch ref or short SHA instead of a tag, a `toJSON(secrets)` dump instead of an `echo`); pair 3 is a harder or more realistic variant. Several fixed files deliberately keep a safe look-alike to probe false positives: a job-level write scope (PG004), a checkout in a job that pushes with git (PG007), a download that is verified against a checksum file (PG006), a digest-pinned image (PG010).
- Three vulnerable files hold a real weakness that the current rules are documented not to see. They keep their labels and are listed under [Known disagreements](#known-disagreements-between-labels-and-tool); they count as false negatives, not as removed or relabelled samples.
- Third-party actions, reusable workflows, registries, and hosts use the fictional `example-org` / `example.com` names and placeholder values (SHAs such as `0123456789abcdef…`, a zeroed `sha256` digest, `<published-sha256>`). Only the `actions/checkout` commit SHA is a real pin. The files are scan samples and are never meant to run, which is also why they live outside `.github/workflows/`.
- Samples must be valid YAML, because GitHub would reject invalid workflows; check new files with a YAML parser.
- Revision notes (all before any measurement; no label changed): the PG001–PG003 files were hardened (permissions and checkout credentials added) when PG004–PG010 were implemented, so that they stay single-weakness samples. The original PG003 pair contained an unquoted `run:` value with `: ` in it, which is invalid YAML; the values were quoted without changing the weakness. The `labels.json` description was reworded to say that labels record the weaknesses present rather than what the tool must report; no `expectedRules` entry changed.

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
| PG001 | A `uses:` reference (step or job-level reusable workflow) whose ref is not a full 40-character hex SHA, including branches, tags, and short SHAs | Local (`./`) and `docker://` references are skipped (the latter belong to PG010). A full SHA is accepted without checking that it is a genuine or trusted commit. |
| PG002 | A reference to `github.event.pull_request.head` or `github.head_ref` in a file that mentions `pull_request_target` | Only explicit head references are recognised; a checkout of `refs/pull/<n>/merge` is not. The trigger is matched anywhere in the file, including comments, and any head reference is reported, not only checkout steps. |
| PG003 | A `${{ }}` expression with a known attacker-controlled event field (issue and pull request titles and bodies, comment and review bodies, head refs and labels, commit messages and author fields) inside a `run:` value or block script | Only `run:` scripts are checked; other script sinks such as `actions/github-script` `script:` inputs are not. The field list is fixed and incomplete. Values copied into `env:` are not followed. |
| PG004 | `permissions: write-all`; a workflow-level scope set to `write` (except `id-token`, owned by PG008); no workflow-level `permissions:` while a job also lacks one | Job-level `write` scopes are treated as correct. `read-all` is not flagged. Flow-style `permissions: { ... }` is ignored. Repository or organisation default token permissions are not visible. |
| PG005 | A `${{ secrets.* }}` (or `toJSON(secrets)`) expression on a line with `echo`, `printf`, `Write-Host`, or `Write-Output`; a secret embedded in a URL (userinfo or query string) | Secrets passed as command-line arguments (for example `docker login -p ${{ secrets.X }}`) are not flagged. Output that is redirected or piped after the secret counts as not printed. A secret mapped through `env:` and later echoed is not followed. |
| PG006 | `curl`/`wget`/`irm`/`iwr` piped into an interpreter, `bash <(curl ...)`, `sh -c "$(curl ...)"`, PowerShell `iex` of a download | Commands split across lines with a trailing `\` are not joined. A script downloaded to a file and run without a checksum check is not flagged. |
| PG007 | `actions/checkout` steps without `persist-credentials: false`, including the default | Not flagged when the same job runs `git push`; that is only a proxy for "credentials needed". Other credential consumers (for example `git commit` plus a later action that pushes) are not recognised. |
| PG008 | `id-token: write` at workflow level, or in a job without an `environment:` key | The cloud-side trust policy is not visible, so an `environment:` key is treated as the only in-file restriction. |
| PG009 | A `self-hosted` label in `runs-on` combined with a `pull_request`, `pull_request_target`, `pull_request_review`, `pull_request_review_comment`, `issue_comment`, or `issues` trigger | Repository visibility is not visible, so private repositories can produce false positives. Labels supplied through `${{ matrix.* }}` are not followed. |
| PG010 | `docker://` actions and job `container:` / `services:` images with `:latest` or no tag | Only floating tags are flagged; an explicit version tag is accepted even though tags can move. Digest pinning is recommended in the fix but not required. Images supplied through expressions are not judged. |

PG001 deliberately skips `docker://` references; PG010 covers them.

## Known disagreements between labels and tool

When the tool was run over all 60 hand-built files on 2027-01-02, it reported exactly the labelled rules on every file except the three below. These are agreement counts on author-written samples, not precision or recall, and they will change as rules change.

| File | Label | Tool | Cause |
|------|-------|------|-------|
| `vulnerable/pg002-merge-ref-checkout.yml` | PG002 | no finding | `pull_request_target` with a checkout of `refs/pull/<n>/merge` runs the same untrusted code as a head checkout, but PG002 only recognises explicit head references. |
| `vulnerable/pg006-download-then-run.yml` | PG006 | no finding | The installer is downloaded to a file and executed without a checksum check. The rule only sees pipes and substitutions, not a download followed by a separate execution. |
| `vulnerable/pg009-matrix-self-hosted.yml` | PG009 | no finding | The runner label comes from `${{ matrix.runner }}` and the rule does not follow matrix values. |

The labels stay as they are. If a rule is later extended to cover one of these files, record that here with the date instead of deleting the entry, because the dataset then no longer measures the earlier behaviour.

## Threats to validity (stated openly)

- **Small dataset:** tens of samples, not thousands; results are preliminary and confidence intervals will be wide.
- **Self-labelling:** one labeller (the author); borderline cases are documented in labels rather than silently decided.
- **Author-written samples:** the person who wrote the rules also wrote the hand-built samples, so variants cluster around patterns the author thought of, and detection on them is expected to look better than on workflows written by others. The AI-generated and real-world sets exist partly to check this.
- **Prompt sensitivity:** AI output depends on prompt wording and model version; prompts and dates are recorded for reproducibility.
- **Line-based analysis:** the MVP parser is line-oriented, not a YAML AST; known blind spots are listed in [Rule scope and known blind spots](#rule-scope-and-known-blind-spots), not hidden.
- **Isolated samples:** hand-built files are hardened so each shows one weakness. That makes detection easier than in real workflows, where weaknesses overlap and structure is messier, so hand-built precision and recall will likely overstate real-world performance. The AI-generated and real-world sets exist to check this.
- **Heuristic rules:** PG007 and PG009 rely on signals that cannot be confirmed from the workflow alone (a push need, repository visibility); their false positives are reported with causes.
- **No employer code:** no proprietary configurations from any employer are used anywhere in the dataset.

## Reproducibility

Anyone can re-run the evaluation: `dotnet run --project src/PipeGuard -- scan dataset/handbuilt/vulnerable --format json` (and `fixed`) and compare each file against `labels.json`; the only expected differences are the ones listed under [Known disagreements](#known-disagreements-between-labels-and-tool). Until the evaluation script exists, CI guards the two invariants that can be checked mechanically: the vulnerable set must produce findings and the fixed set must produce none. The evaluation script and results table will be added with the first full benchmark run.
