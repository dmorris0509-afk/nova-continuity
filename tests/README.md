# Tests

High-level testing strategy:
- Unit tests: fast, colocated with code
- Integration tests: containerized, use testcontainers or docker-compose
- E2E tests: full stack, gated in CI

See `backend/tests/` for an example layout and tests.
