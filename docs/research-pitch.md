# Research Pitch — Security of AI-Generated CI/CD Configurations

*One-page pitch derived from the PipeGuard project. Draft, 2026-12-30.*

## Problem

CI/CD pipelines are privileged: they hold source access, signing keys, and cloud credentials. Known workflow weaknesses — unpinned third-party actions, `pull_request_target` checkouts of fork code ("pwn requests"), and script injection from untrusted event data — repeatedly lead to supply-chain compromise. At the same time, developers increasingly delegate workflow authoring to AI assistants. Whether AI-generated pipelines systematically reproduce these weaknesses, and how reliably lightweight static analysis can detect and explain them, is an open empirical question.

## Background

My Tampere University master's thesis, *Security Automation in DevOps: Detection and Mitigation of Vulnerabilities in DevOps Pipeline* (2025), surveyed pipeline vulnerability classes and mitigation automation. PipeGuard turns that analysis into an instrument: a rule-based auditor for GitHub Actions plus a labelled benchmark dataset, so claims about detection quality are measured rather than asserted. Nine years of senior software engineering (.NET/Azure, industrial automation with OPC UA/PLC systems) inform the practical side: fixes must be changes a working developer will actually accept.

## Research questions

1. **Prevalence:** How frequently do AI-generated GitHub Actions workflows (and accompanying code) contain known weakness classes (PG001–PG010), compared with hand-written examples?
2. **Detectability:** What precision, recall, and false-positive rate do transparent static rules achieve per weakness class, and where do they fail (parsing limits, context sensitivity, intentional exceptions)?
3. **Remediation:** Can generated fix explanations reduce recurrence — i.e., when a developer (or an AI assistant given the finding) revises a flagged workflow, does the weakness actually disappear without breaking the pipeline?

## Method (current MVP)

- Ten weakness classes grounded in GitHub's security-hardening guidance and CWE entries, implemented as independent, tested rules.
- Hand-built dataset of 30 vulnerable/fixed workflow pairs (three per rule) with ground-truth labels written before tool execution.
- AI-generated dataset with recorded prompt, model, and date per sample; manual labelling against the same weakness classes.
- Metrics per rule: precision, recall, F1, false-positive analysis, scan time. Limitations (small, self-labelled dataset) documented in `docs/methodology.md`.

## Expected contribution and PhD directions

A reproducible benchmark and open tool for pipeline-security detection, plus empirical evidence on AI-generated configuration risk. Natural PhD extensions: context-aware analysis beyond line patterns (data-flow from event payload to shell), Azure DevOps/GitLab generalisation, longitudinal measurement as AI models change, and human-factors study of fix acceptance. The industrial/OT angle — pipeline security for automation software — is a further differentiator from my professional background.

## Status

MVP in progress: all ten rules (PG001–PG010) are implemented and tested, with three hand-built vulnerable/fixed pairs per rule; the AI-generated set and the full evaluation are planned over the following weeks (see `../PLAN.md`). No results are claimed until measured.
