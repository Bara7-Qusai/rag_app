# XDR log analysis assistant (RAG)

An assistant that reads security alerts, summarises them, and answers an analyst's questions about them. It is the AI part of our graduation project at Sudan University of Science and Technology: an open-source security platform built from Wazuh, Zeek, TheHive and MISP for organisations that cannot afford commercial tools.

## What it does

- Reads alert files in JSON. It recognises Wazuh, TheHive and Suricata formats, and falls back to a generic reader for other files.
- Groups related Wazuh alerts by machine, user, source IP and 10-minute window, so the model sees an event and not single log lines.
- Searches the alerts with embeddings, then re-ranks the results for security work.
- Extracts indicators of compromise and maps alerts to MITRE ATT&CK techniques.
- Returns structured answers with severity, indicators and recommended actions.

## How it works

```text
Alert file (JSON)
   -> group related alerts
   -> embed with nomic-embed-text
   -> store in pgvector (or Qdrant)
   -> retrieve and re-rank
   -> Llama 3.1 8B through Ollama
   -> structured answer or summary
```

The re-ranking score combines:

| Signal | Weight |
| --- | --- |
| Semantic similarity | 0.45 |
| Security priority list | 0.30 |
| Alert level | 0.10 |
| Keyword matches | 0.08 |
| MITRE technique present | 0.04 |
| Part of a larger alert group | 0.03 |

## Known limits

- The priority list is written by hand, and part of it names one machine and one IP address from our own lab. Change `PRIORITY` in `src/controllers/NLPController.py` before using it on another network.
- We tested it only on a small set of alerts from our lab.
- A summary can read well and still be wrong, so check it against the original alerts. Measuring this properly is the next step.

## Run it

You need Python, Docker and [Ollama](https://ollama.com).

1. Install the packages:

   ```bash
   pip install -r src/requirements.txt
   ```

2. Create your settings file, then fill in your own values. Never commit `.env`.

   ```bash
   cp src/.env.example src/.env
   ```

3. Pull the models:

   ```bash
   ollama pull llama3.1:8b-instruct-q5_0
   ollama pull nomic-embed-text
   ```

4. Start the vector database:

   ```bash
   cd docker
   docker compose up -d pgvector
   ```

5. Create the database tables. Copy `alembic.ini.example` to `alembic.ini` and set your database address first.

   ```bash
   cd ../src/models/db_schemes/rag_app
   alembic upgrade head
   ```

6. Start the API from the `src` folder:

   ```bash
   uvicorn main:app --reload --host 0.0.0.0 --port 5002
   ```

## Main endpoints

| Method | Path | Use |
| --- | --- | --- |
| POST | `/api/v1/data/upload/{project_id}` | Upload an alert file |
| POST | `/api/v1/data/process/{project_id}` | Split it into alert groups |
| POST | `/api/v1/nlp/index/push/{project_id}` | Store the embeddings |
| POST | `/api/v1/nlp/index/search/{project_id}` | Search the alerts |
| POST | `/api/v1/nlp/index/answer/{project_id}` | Ask a question |
| POST | `/api/v1/nlp/index/summarize/{project_id}` | Summarise a file |

A Postman collection is in `src/assets/`.

## Credits

Built on [mini-rag](https://github.com/bakrianoo/mini-rag) by Abu Bakr Soliman (Apache 2.0). The alert parsing and grouping, security re-ranking, MITRE mapping, alert summaries and security prompts were added for this project.

## Author

Barah Qusai: [LinkedIn](https://www.linkedin.com/in/barah-qusai/)

Released under the Apache License 2.0.
