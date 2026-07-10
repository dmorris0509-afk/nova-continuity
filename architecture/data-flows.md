# Architecture — Data Flows

Document typical data flows: ingestion -> event persisted -> ledger signed -> outbox created -> publisher -> projections updated.

Include data lineage: how to trace a claim back to the original event and ledger signature.
