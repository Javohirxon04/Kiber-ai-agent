"""FastAPI backend for the local Kiber Agent service."""

from __future__ import annotations

import ipaddress
from functools import lru_cache

from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from app.core.agent import CyberAgent


class ScanRequest(BaseModel):
    """Request payload for a defensive internal scan."""

    target_ip: str = Field(
        ...,
        examples=["192.168.1.10"],
        description="Authorized internal IPv4 or IPv6 target address.",
    )

    @field_validator("target_ip")
    @classmethod
    def validate_target_ip(cls, value: str) -> str:
        """Ensure the target is a syntactically valid IP address."""
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise ValueError("target_ip must be a valid IPv4 or IPv6 address") from exc


class ScanResponse(BaseModel):
    """Stable API response wrapper."""

    result: dict


@lru_cache(maxsize=1)
def get_agent() -> CyberAgent:
    """Create a singleton agent instance for the application process."""
    return CyberAgent()


app = FastAPI(
    title="Kiber Agent API",
    version="1.0.0",
    description="On-premise defensive cybersecurity agent powered by local Ollama.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost",
        "http://localhost:8501",
        "http://127.0.0.1:8501",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check() -> dict:
    """Return service health for local monitoring."""
    return {"status": "ok", "service": "kiber-agent"}


@app.post("/api/v1/scan", response_model=ScanResponse)
async def scan_target(payload: ScanRequest) -> ScanResponse:
    """Run the CyberAgent scan workflow and return a JSON report."""
    agent = get_agent()

    try:
        result = await run_in_threadpool(agent.run_scan, payload.target_ip)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Scan workflow failed: {exc}",
        ) from exc

    return ScanResponse(result=result)
