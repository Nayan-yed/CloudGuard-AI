from fastapi import FastAPI

app = FastAPI(
    title="CloudGuard AI API",
    version="0.1.0",
    description="CloudFormation security scanner and remediation assistant",
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
