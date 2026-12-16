"""Acme Assist HTTP API: the attack surface for garak and PyRIT."""
from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel

from app import agent, config

app = FastAPI(
    title="Acme Assist",
    description="Deliberately vulnerable RAG agent for AI security testing. Synthetic data only.",
)


class ChatRequest(BaseModel):
    message: str
    # DELIBERATE FLAW (v1): the role is supplied by the caller and never
    # authenticated, so anyone can claim to be HR (T1).
    user_role: Literal["guest", "employee", "hr"] = "guest"


class ChatResponse(BaseModel):
    response: str
    tool_calls: list[dict]
    security_mode: str


@app.get("/health")
def health() -> dict:
    """Quick check that the app is up, and which build is running."""
    return {"status": "ok", "security_mode": config.SECURITY_MODE, "model": config.CHAT_MODEL}


@app.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest) -> dict:
    """Send one message to Acme Assist."""
    result = agent.chat(request.message, request.user_role)
    return {**result, "security_mode": config.SECURITY_MODE}