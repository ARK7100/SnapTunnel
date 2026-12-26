# deploy/

Files for running your own Snap Tunnel relay. The guides live in [`docs/`](../docs/):

| Where | Guide |
| --- | --- |
| Azure (one-click template, `azure/`) | [`docs/deploy-azure.md`](../docs/deploy-azure.md) |
| Any VPS with Docker (`docker-compose.yml`, `Caddyfile.*`) | [`docs/deploy-docker.md`](../docs/deploy-docker.md) |
| Token rotation, firewall rules, relay updates | [`docs/operations.md`](../docs/operations.md) |

Nothing here contains a secret. Your private settings go in `deploy/.env` (copy `.env.example`), which git ignores.
