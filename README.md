# PE Analysis Agent

A self-hosted static analyser for Windows PE files. You upload a binary, a LangGraph pipeline extracts features with native tools, an optional LLM decides what to inspect next, and the result is a scored verdict with evidence links, an execution trace and a PDF report.

Samples are never executed. Nothing is uploaded to a third party except the SHA-256 when you configure a reputation API.

## How it works

The pipeline is a LangGraph `StateGraph` (`app/agents/graph.py`). It always runs these steps in order:

| Step | What it does |
|---|---|
| unpack | Detects archives and unpacks one level in a scratch directory |
| triage | File type, SHA-256, size |
| evidence | pefile parsing, YARA, string and IOC extraction, optional FLOSS |
| behaviour | Maps imports and strings to capabilities, each tied to evidence IDs |
| context | ATT&CK mapping, local notes, optional hash reputation, optional Neo4j history |
| verify | Re-checks every fact against the stored bytes and drops what it cannot prove |
| narrate | Writes the summary from verified facts only |
| publish | Scores, stores the report, generates the PDF and the evidence graph |

Triage, evidence, behaviour and context each run the same tool-calling loop (`app/agents/loop.py`): the model picks a tool, Pydantic validates the arguments, the tool runs, and the result is added to the evidence set. A few tools are mandatory, so a model that calls nothing still produces a usable report.

PE parsing uses pefile. LIEF is kept as the fallback for ELF, Mach-O and PE files pefile refuses to parse. YARA and the parsers run in a separate process with CPU, memory and wall-clock limits.

## What the LLM is and is not allowed to do

- The verdict and risk score are computed by `app/analysis/scoring.py` from verified evidence. The model cannot change them.
- Every capability and technique must carry an evidence ID. The verify step removes anything whose evidence is missing.
- The model cannot pass a file path to a tool; paths come from graph state.
- Sample content is fenced before it reaches the prompt, and text that tries to instruct an AI analyst is recorded as a finding.
- With no LLM key configured the pipeline still runs. It uses the required tools and rule-based explanations, and the result is labelled `deterministic`.

## Quick start

Requires Docker and about 8 GB of RAM free.

```bash
cp .env.example .env      # fill in SECRET_KEY and NEO4J_PASSWORD
docker compose up --build
docker compose exec api python -m app.cli create-user you@example.com
```

Open http://localhost:8080. API docs are at http://localhost:8080/api/docs, and `GET /api/ready` reports which integrations are configured.

To run the API on the host instead:

```bash
docker compose up -d postgres redis neo4j
uv sync
uv run alembic upgrade head
uv run python -m app.cli create-user you@example.com
uv run celery -A app.workers.celery_app worker --loglevel=INFO --concurrency=2
uv run uvicorn app.main:app --port 8020 --reload --reload-dir app
```

## Configuration

Everything except `SECRET_KEY` and `NEO4J_PASSWORD` is optional.

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Signs session cookies. Generate with `openssl rand -hex 32`. |
| `NEO4J_PASSWORD` | Password for the bundled Neo4j instance. |
| `MAX_UPLOAD_BYTES` | Upload ceiling, 100 MB by default. |
| `LLM_MODEL`, `LLM_API_KEY` | Any `provider:model` accepted by LangChain's `init_chat_model`. Blank key means deterministic mode. |
| `LLM_BASE_URL` | OpenAI-compatible endpoint, for Ollama, vLLM or a gateway. |
| `VIRUSTOTAL_API_KEY`, `OTX_API_KEY` | Hash lookups only. The sample is never uploaded. |
| `LANGSMITH_TRACING`, `LANGSMITH_API_KEY` | Tracing. Prompts contain sample strings, so this is off by default. |
| `SITE_ADDRESS`, `COOKIE_SECURE` | Set both when serving over HTTPS behind Caddy. |

For HTTPS on a server with ports 80 and 443 open:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

Caddy issues and renews the certificate. Postgres, Redis and Neo4j are published only on loopback; keep the rest of the ports closed.

## HTTP API

| Route | Purpose |
|---|---|
| `POST /api/auth/login` | Session cookie |
| `POST /api/analyses` | Upload a file, returns an analysis ID |
| `GET /api/analyses/{id}` | Status, verdict, evidence and trace |
| `GET /api/analyses/{id}/report.pdf` | PDF report |
| `GET /api/analyses` | Your own analyses only |
| `GET /api/ready` | Configured integrations |

Analyses run in a Celery worker, so uploads return immediately and the client polls for status.

## Repository layout

```
app/agents/        LangGraph pipeline, tool loop, prompts, verification
app/analysis/      pefile and LIEF parsing, YARA, capabilities, scoring
app/api/           FastAPI routes
app/reporting/     PDF report and evidence graph
app/knowledge/     ATT&CK notes and threat notes read by the context agent
app/analysis/rules YARA rules
frontend/          Static HTML, CSS and JavaScript served by Caddy
scripts/           Benchmark scripts (see below)
tests/             Pytest suite, no services required
```

## Evaluation scripts

Three scripts produce the numbers used to check this project. They are not part of the running service.

```bash
# 50 constructed PE files with known ground truth
uv run python -m scripts.evaluate --samples 50

# 50 real Windows PE files, pefile cross-checked against LIEF
uv run python -m scripts.evaluate_real --source /samples --samples 50

# Pure-prompt baseline vs the pipeline, both checked against ground truth
uv run python -m scripts.hallucination_eval --samples 8 --real-dir /samples \
    --base-url http://host.docker.internal:11435/v1
```

Results measured on this machine:

- Real files: 900 field checks across 50 binaries, all matching LIEF. Mean pefile parse time 0.19 s. End-to-end analysis without an LLM: 2–4 s per sample.
- Constructed files: about 45% of the pure-prompt feature claims were unsupported by the sample; the pipeline's structured output had none.
- Real files: the ungrounded rate was 6.25% of 16 baseline claims versus 1.91% of 209 pipeline claims. The baseline abstains on most benign files, so this comparison is weak and should not be read as a model-quality benchmark.

The reports are written to `evaluation/` as JSON.

## Tests

```bash
uv run pytest
uv run ruff check app tests
```

The suite needs no database or queue. It uses generated, non-functional PE files, and a scripted chat model stands in for the LLM.

## Limits

- Static analysis only. Packed, obfuscated or script-based samples can produce an incomplete picture; the report says so when evidence is thin.
- The bundled YARA rules describe generic techniques. Family names appear only after you add rules or configure VirusTotal.
- One level of archive unpacking. Nested archives are reported, not followed.
- The UI and the API are single-tenant in practice: accounts are created from the CLI, and registration is off unless you enable it.
- Neo4j matching is optional. Leave `NEO4J_URI` blank to skip it.
