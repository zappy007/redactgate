from fastapi import FastAPI

app = FastAPI(title="RedactGate", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness check used by tests, Nginx and the rolling-update script."""
    return {"status": "ok"}