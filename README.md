# Nova Continuity — Constitutional Intelligence Platform

This repository is the canonical source for the Constitutional Intelligence Platform. It is organized to keep governance, architecture, evidence and implementation separate and traceable.

Top-level layout (high-level):

- architecture/        — system context, components, data flows, diagrams
- governance/         — governance policies, roles, audits
- decisions/          — Architectural Decision Records (ADRs)
- evidence/           — immutable evidence, experiment outputs, datasets references
- services/           — implementation services (each service is an independent subsystem)
- libs/               — small shared libraries / SDKs
- infra/              — deployment manifests, k8s, terraform, docker-compose
- tests/              — cross-service integration and E2E tests
- docs/               — developer and user-facing docs and how-tos
- tools/              — developer tooling, codegen, scripts
- ci/                 — CI job fragments and policies (supplement to .github/workflows)

See decisions/ for ADRs and architecture/ for system descriptions. Follow CONTRIBUTING.md for process.
