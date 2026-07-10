# Architecture — Components

Describe major components and responsibilities. For example:

- governance-svc: enforces policies, manages contracts and audits.
- api: public HTTP API and ingestion surface.
- event-store: canonical event + ledger store (events, ledger records).
- projections: read models built from events.
- outbox/publisher: reliable delivery to external systems.

For each component include responsibilities, interfaces, and required SLAs.
