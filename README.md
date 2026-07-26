# GA5 one-run server

This repo exposes the main HTTP surfaces for Q2, Q3, Q4, Q5, Q6, Q8, Q9, Q10, and Q11 from one codebase.

## Run locally

```bash
pip install -r requirements.txt
uvicorn app:app --reload --host 0.0.0.0 --port 8000
```

## Important environment variables


## Routes

- `POST /prorate`
- `POST /q3/check`
- `POST /q4/scan`
- `POST /q5/check`
- `POST /mcp`
- `POST /q8/check`
- `POST /q9/mailroom`
- `GET /a2a/.well-known/agent-card.json`
- `POST /a2a/message:send`
- `GET /a2a/tasks`
- `GET /a2a/tasks/{id}`
- `POST /a2a/tasks/{id}:cancel`
- `POST /v2/incidents`
- `POST /v2/incidents/{runId}/receipts`
- `GET /v2/incidents/{runId}`
