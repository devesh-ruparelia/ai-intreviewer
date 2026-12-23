# AI Partner Interviewer

Zero-dependency Python 3 + vanilla HTML/JS technical interview workspace that evaluates **AI fluency, verification, and engineering judgment** using a Sandboxed AI Assistant (with customizable planted bugs), a proactive Partner Agent, live code diffs, SQLite telemetry, and an automated Evaluator.

## Quickstart

```bash
# Optional: set GEMINI_API_KEY for live LLM mode (runs in intelligent Mock Mode without it)
export GEMINI_API_KEY="your-api-key"

python3 server.py
```

Open `http://localhost:8000`.

## Run the Test Suite

```bash
python3 -m unittest discover -s tests -v
```
