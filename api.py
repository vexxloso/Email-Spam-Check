#!/usr/bin/env python3
"""HTTP API for spam preflight checks."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from spam_preflight import DEFAULT_RULE_FILE, DEFAULT_SPAM_LIST_FILE, analyze_message


ROOT = Path(__file__).resolve().parent
INDEX_FILE = ROOT / "index.html"

app = FastAPI(title="Spam Check API")


class CheckRequest(BaseModel):
    subject: str = ""
    body: str = ""
    sender: str = ""
    reply_to: str = Field(default="", alias="reply_to")
    recipient: str = ""
    html: bool = False
    attachments: list[str] = []
    spf: str = "unknown"
    dkim: str = "unknown"
    dmarc: str = "unknown"


@app.get("/api/config")
def config() -> dict[str, str]:
    return {
        "message": "API ready",
        "rule_file": DEFAULT_RULE_FILE.name,
        "spam_list_file": DEFAULT_SPAM_LIST_FILE.name,
    }


@app.post("/api/check")
def check_message(payload: CheckRequest) -> dict:
    report = analyze_message(
        payload.subject,
        payload.body,
        sender=payload.sender or payload.reply_to,
        recipient=payload.recipient,
        html=payload.html,
        attachments=payload.attachments,
        spf=payload.spf,
        dkim=payload.dkim,
        dmarc=payload.dmarc,
        rule_file=DEFAULT_RULE_FILE,
        spam_list_file=DEFAULT_SPAM_LIST_FILE,
    )
    return {
        "score": report.score,
        "level": report.level,
        "summary": report.summary,
        "findings": [
            {
                "code": finding.code,
                "severity": finding.severity,
                "message": finding.message,
                "points": finding.points,
            }
            for finding in report.findings
        ],
    }


@app.get("/")
def home() -> FileResponse:
    return FileResponse(INDEX_FILE)


app.mount("/static", StaticFiles(directory=str(ROOT)), name="static")


def webapp_url() -> str:
    return os.environ.get("WEBAPP_URL", "http://127.0.0.1:8000/")
