#!/usr/bin/env python3
"""Telegram bot for spam preflight checks."""

from __future__ import annotations

import json
import os
import asyncio
from dataclasses import asdict

from dotenv import load_dotenv
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update, WebAppInfo
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters

from api import webapp_url
from spam_preflight import analyze_message


load_dotenv()
TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")


def make_webapp_button() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[InlineKeyboardButton("Open Spam Checker", web_app=WebAppInfo(url=webapp_url()))]]
    )


def format_report(report: dict) -> str:
    lines = [
        f"Score: {report.get('score', 0)}/100",
        f"Level: {str(report.get('level', 'low')).upper()}",
        "",
        "Reasons:",
    ]
    findings = report.get("findings", [])
    if findings:
        for finding in findings[:8]:
            lines.append(f"- [{finding.get('severity', 'low').upper()}] {finding.get('message', '')}")
    else:
        lines.append("- No major warnings")
    return "\n".join(lines)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "Send me a message to score it, or open the full checker:",
        reply_markup=make_webapp_button(),
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "Send plain text here for a quick score, or tap the button for the full compose UI.",
        reply_markup=make_webapp_button(),
    )


async def score_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.message
    if not message or not message.text:
        return

    report = analyze_message(
        subject="",
        body=message.text,
        sender="",
        recipient="",
        html=False,
        attachments=[],
        spf="unknown",
        dkim="unknown",
        dmarc="unknown",
    )
    await message.reply_text(format_report({
        "score": report.score,
        "level": report.level,
        "findings": [asdict(finding) for finding in report.findings],
    }))


async def handle_web_app_data(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    if not message or not message.web_app_data:
        return

    try:
        payload = json.loads(message.web_app_data.data)
    except json.JSONDecodeError:
        await message.reply_text("Could not read the submitted data from the web app.")
        return

    report = await asyncio.to_thread(
        analyze_message,
        payload.get("subject", ""),
        payload.get("body", ""),
        sender=payload.get("sender", ""),
        recipient=payload.get("recipient", ""),
        html=bool(payload.get("html", False)),
        attachments=list(payload.get("attachments", [])),
        spf=payload.get("spf", "unknown"),
        dkim=payload.get("dkim", "unknown"),
        dmarc=payload.get("dmarc", "unknown"),
    )

    await message.reply_text(
        format_report(
            {
                "score": report.score,
                "level": report.level,
                "findings": [asdict(finding) for finding in report.findings],
            }
        ),
    )


def main() -> int:
    if not TOKEN:
        raise SystemExit("TELEGRAM_BOT_TOKEN is not set")

    app = Application.builder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(MessageHandler(filters.StatusUpdate.WEB_APP_DATA, handle_web_app_data))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, score_text))
    app.run_polling()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
