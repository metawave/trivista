# Trivista

Trivista shows for each product (an app, service or library) which risks sit in its source, its images and the environments it runs in, and whether they rise or fall over time: vulnerabilities, misconfigurations, secrets and licenses. CI uploads [Trivy](https://trivy.dev) SBOMs and scans, systems report which image versions run where, and Trivista evaluates the SBOMs itself after every upload and every night.

**Status:** being rebuilt from scratch ([ADR 0012](docs/adr/0012-rebuild-risk-per-product.md)), slice by slice along [`docs/rebuild-plan.md`](docs/rebuild-plan.md). The previous version lives in the history up to commit `ab41534`.

The vocabulary is in [`CONTEXT.md`](CONTEXT.md), the decisions in [`docs/adr/`](docs/adr).
