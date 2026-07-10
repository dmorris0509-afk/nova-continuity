# 0001 - Monorepo with per-service isolation

Date: 2026-07-10
Status: accepted

## Context
We need to maintain strong cross-service coherence, centralized governance, and traceability for ADRs and evidence during early development.

## Decision
Use a monorepo layout containing `services/`, `libs/`, `architecture/`, `governance/`, `decisions/`, and `evidence/`. Enforce per-service boundaries and independent tests.

## Consequences
- Pros: single source for ADRs, easier coordinated changes and refactors, atomic commits.
- Cons: CI complexity and larger repo size as the platform grows.

## Mitigations
- Use path-based CI triggers, per-service tests, and separate long-running integration pipelines.

## Alternatives considered
- Polyrepo: rejection due to increased friction for cross-cutting changes and ADR centralization.

## Links
- architecture/system-context.md
