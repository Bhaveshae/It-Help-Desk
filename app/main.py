from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from pathlib import Path
from typing import Optional
from app.engine import HelpdeskEngine

app = FastAPI(title="Zycus IT Helpdesk AI Assistant")
engine = HelpdeskEngine()

class ChatRequest(BaseModel):
    user_id: str
    message: str
    simulate_timeout: bool = False
    force_llm_offline: bool = False

class OverrideRequest(BaseModel):
    category: Optional[str] = None
    priority: Optional[str] = None
    outcome: Optional[str] = None
    reason: str

@app.get("/", response_class=HTMLResponse)
def index():
    return Path("static/index.html").read_text(encoding="utf-8")

@app.get("/api/state")
def get_state():
    return {"users": engine.store.users, "categories": engine.rules["categories"], "conversations": list(reversed(engine.conversations)), "tickets": list(reversed(engine.store.tickets))}

@app.post("/api/chat")
def chat(req: ChatRequest):
    return engine.process_message(req.user_id, req.message, req.simulate_timeout, req.force_llm_offline)

@app.post("/api/override/{conv_id}")
def override(conv_id: int, req: OverrideRequest):
    return engine.override_decision(conv_id, req.category, req.priority, req.outcome, req.reason)
