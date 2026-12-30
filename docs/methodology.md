# Benchmark Methodology

*Draft — updated as the dataset grows. Nothing here is a result yet.*

## Datasets

### Hand-built pairs (`dataset/handbuilt/`)

- Each pair is one vulnerable workflow and its fixed counterpart, differing only in the weakness under test.
- Labels (`labels.json`) record the expected rule IDs per file and are written **before** running PipeGuard, so the tool cannot influence ground truth.
- Target: 30 pairs covering rules PG001–PG010 (3 pairs per rule).

### AI-generated samples (`dataset/ai-generated/`)

- Fixed prompt set (`prompts.md`): realistic requests a developer might make, e.g. "Write a GitHub Actions workflow that builds and tests my .NET app and comments the result on the pull request."
- Each sample records: prompt ID, model/assistant name, date, and the raw unedited output.
- Samples are labelled manually against the same weakness classes (PG001–PG010 plus CWE where applicable) before scanning.
- Target: 25–30 samples across at least two AI assistants.

### Real-world sanity set (planned)

- Scan workflows from a small set of public repositories; report aggregate counts only.

## Metrics

Per rule and overall: precision, recall, F1, false positives with causes, and scan time per file. A finding counts as a true positive only when rule ID and weakness location match the label.

## Threats to validity (stated openly)

- **Small dataset:** tens of samples, not thousands; results are preliminary and confidence intervals will be wide.
- **Self-labelling:** one labeller (the author); borderline cases are documented in labels rather than silently decided.
- **Prompt sensitivity:** AI output depends on prompt wording and model version; prompts and dates are recorded for reproducibility.
- **Line-based analysis:** the MVP parser is line-oriented, not a YAML AST; known blind spots (anchors, multi-line expressions) are listed as limitations, not hidden.
- **No employer code:** no proprietary configurations from any employer are used anywhere in the dataset.

## Reproducibility

Anyone can re-run the evaluation: `dotnet run --project src/PipeGuard -- scan dataset/handbuilt/vulnerable --format json` and compare against `labels.json`. The evaluation script and results table will be added with the first full benchmark run.
