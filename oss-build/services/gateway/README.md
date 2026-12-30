# gateway

Only public entry point. Built: `GET /healthz`, `POST /webhooks/github` (see `src/gateway/webhook.py` for the order of checks). Not built: the route table for other services, authentication for other clients.

See ../../README.md.
