#!/usr/bin/env python3
"""Preflight spam-risk checker for outgoing email.

This tool is meant to warn before sending, not to guarantee inbox placement.
It combines rule-based heuristics, spam phrase matching, and authentication
status checks into a single risk score.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable


DEFAULT_RULE_FILE = Path(__file__).with_name("rule.txt")
DEFAULT_SPAM_LIST_FILE = Path(__file__).with_name("spam-word-list.txt")

SHORTENER_DOMAINS = {
    "bit.ly",
    "goo.gl",
    "tinyurl.com",
    "t.co",
    "ow.ly",
    "buff.ly",
    "rebrand.ly",
    "is.gd",
    "cutt.ly",
}

RISKY_ATTACHMENTS = {".exe", ".zip", ".swf", ".js", ".scr", ".bat", ".cmd", ".ps1"}
MARKETING_HINTS = {
    "unsubscribe",
    "marketing",
    "promotion",
    "offer",
    "sale",
    "deal",
    "limited time",
    "act now",
    "order now",
}

COMMON_SINGLE_WORDS = {
    "now",
    "here",
    "click",
    "check",
    "get",
    "just",
    "only",
    "this",
    "that",
    "from",
    "have",
    "more",
}


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    points: int


@dataclass
class Report:
    score: int
    level: str
    findings: list[Finding]
    summary: list[str]


def read_text_file(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")


def load_phrases(path: Path) -> list[str]:
    raw = read_text_file(path)
    phrases: list[str] = []
    for chunk in re.split(r"[\n,]+", raw):
        phrase = " ".join(chunk.strip().split())
        if not phrase:
            continue
        phrases.append(phrase)
    return phrases


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def find_urls(text: str) -> list[str]:
    url_pattern = re.compile(r"https?://[^\s<>()\"]+|www\.[^\s<>()\"]+", re.I)
    return url_pattern.findall(text)


def extract_domain(url: str) -> str:
    cleaned = re.sub(r"^https?://", "", url, flags=re.I)
    cleaned = cleaned.split("/", 1)[0]
    return cleaned.lower()


def count_sentences(text: str) -> int:
    parts = re.split(r"[.!?]+", text)
    return sum(1 for part in parts if part.strip())


def count_words(text: str) -> int:
    return len(re.findall(r"\b[\w'-]+\b", text))


def count_excessive_symbols(text: str) -> int:
    return len(re.findall(r"[!$%&*_=+<>^~]{2,}", text))


def has_all_caps_subject(subject: str) -> bool:
    letters = re.sub(r"[^A-Za-z]+", "", subject)
    return bool(letters) and letters.isupper() and len(letters) >= 4


def subject_ends_oddly(subject: str) -> bool:
    return subject.endswith("?") or subject.endswith(" ")


def attachment_risk(attachments: Iterable[str]) -> list[str]:
    risky: list[str] = []
    for item in attachments:
        suffix = Path(item).suffix.lower()
        if suffix in RISKY_ATTACHMENTS:
            risky.append(item)
    return risky


def phrase_matches(text: str, phrases: list[str], limit: int = 15) -> list[str]:
    haystack = normalize(text)
    matches: list[str] = []
    for phrase in phrases:
        needle = normalize(phrase)
        if needle and needle in haystack:
            matches.append(phrase)
            if len(matches) >= limit:
                break
    return matches


def phrase_weight(phrase: str) -> int:
    words = phrase.split()
    if len(words) > 1:
        return 5 if len(words) >= 3 else 4

    token = re.sub(r"[^a-z0-9]", "", phrase.lower())
    if not token or token in COMMON_SINGLE_WORDS:
        return 0
    if token in {"free", "sale", "offer", "win", "deal", "cash", "bonus", "money", "urgent", "limited", "guaranteed"}:
        return 3
    if len(token) <= 4:
        return 1
    return 2


def scored_phrase_points(hits: list[str]) -> tuple[int, list[str]]:
    scored = [(phrase_weight(hit), hit) for hit in hits]
    scored = [(points, hit) for points, hit in scored if points > 0]
    scored.sort(key=lambda item: (-item[0], item[1].lower()))
    total = sum(points for points, _ in scored)
    display = [hit for _, hit in scored[:5]]
    return total, display


def add_finding(findings: list[Finding], code: str, severity: str, message: str, points: int) -> None:
    findings.append(Finding(code=code, severity=severity, message=message, points=points))


def analyze_message(
    subject: str,
    body: str,
    *,
    sender: str = "",
    recipient: str = "",
    html: bool = False,
    attachments: list[str] | None = None,
    spf: str = "unknown",
    dkim: str = "unknown",
    dmarc: str = "unknown",
    rule_file: Path = DEFAULT_RULE_FILE,
    spam_list_file: Path = DEFAULT_SPAM_LIST_FILE,
) -> Report:
    attachments = attachments or []
    findings: list[Finding] = []
    score = 0

    spam_phrases = load_phrases(spam_list_file)
    rule_text = read_text_file(rule_file) if rule_file.exists() else ""

    subject_norm = normalize(subject)
    body_norm = normalize(body)
    combined = f"{subject}\n{body}"

    if has_all_caps_subject(subject):
        add_finding(findings, "subject_all_caps", "high", "Subject is written in all caps.", 12)
    if subject_ends_oddly(subject):
        add_finding(findings, "subject_ending", "medium", "Subject ends with a question mark or trailing space.", 6)
    if re.search(r"\btest(?:ing)?\b", subject, re.I):
        add_finding(findings, "subject_test", "high", "Subject contains test/testing language.", 15)
    if re.search(r"!{2,}", subject):
        add_finding(findings, "subject_exclaim", "medium", "Subject has repeated exclamation marks.", 8)

    subject_phrase_hits = phrase_matches(subject, spam_phrases)
    subject_phrase_points, subject_phrase_display = scored_phrase_points(subject_phrase_hits)
    if subject_phrase_points:
        add_finding(
            findings,
            "subject_spam_phrases",
            "high" if subject_phrase_points >= 6 else "medium",
            f"Subject matches spam phrases: {', '.join(subject_phrase_display)}.",
            min(subject_phrase_points, 20),
        )

    body_phrase_hits = phrase_matches(body, spam_phrases)
    body_phrase_points, body_phrase_display = scored_phrase_points(body_phrase_hits)
    if body_phrase_points:
        add_finding(
            findings,
            "body_spam_phrases",
            "high",
            f"Body matches spam phrases: {', '.join(body_phrase_display)}.",
            min(body_phrase_points, 30),
        )

    urls = find_urls(combined)
    if len(urls) > 3:
        add_finding(findings, "too_many_links", "medium", f"Message contains {len(urls)} links.", 10)
    for url in urls:
        domain = extract_domain(url)
        if domain in SHORTENER_DOMAINS:
            add_finding(findings, "shortened_url", "high", f"Shortened link detected: {url}.", 15)
        if sender and sender.split("@")[-1].lower() not in domain and domain.count(".") >= 1:
            add_finding(findings, "link_domain_mismatch", "medium", f"Link domain {domain} does not match sender domain.", 8)

    sentence_count = count_sentences(body)
    word_count = count_words(body)
    if sentence_count < 5 and word_count >= 20:
        add_finding(findings, "too_few_sentences", "medium", "Body has fewer than 5 sentences.", 8)
    if word_count < 40:
        add_finding(findings, "short_body", "medium", "Body looks very short for a bulk message.", 6)

    if count_excessive_symbols(combined):
        add_finding(findings, "symbol_noise", "medium", "Message contains repeated special symbols.", 8)
    if re.search(r"(^|\s)[^A-Za-z0-9]{3,}", body):
        add_finding(findings, "leading_symbols", "medium", "Body has lines or sentences that start with special symbols.", 5)

    if html or re.search(r"<[a-z][\s\S]*>", body, re.I):
        img_count = len(re.findall(r"<img\b", body, re.I))
        text_like = len(re.findall(r"[A-Za-z]{4,}", re.sub(r"<[^>]+>", " ", body)))
        if img_count and text_like < img_count * 2:
            add_finding(findings, "image_heavy_html", "high", "HTML message looks image-heavy.", 15)
        if "<style" in body.lower() or "display:none" in body.lower():
            add_finding(findings, "hidden_html", "high", "HTML contains hidden or styled-away content.", 15)

    risky_files = attachment_risk(attachments)
    if risky_files:
        add_finding(
            findings,
            "risky_attachments",
            "high",
            f"Risky attachment types detected: {', '.join(risky_files)}.",
            20,
        )

    if spf.lower() != "pass":
        add_finding(findings, "spf", "high", f"SPF status is {spf!r}.", 18)
    if dkim.lower() != "pass":
        add_finding(findings, "dkim", "high", f"DKIM status is {dkim!r}.", 18)
    if dmarc.lower() != "pass":
        add_finding(findings, "dmarc", "high", f"DMARC status is {dmarc!r}.", 18)

    if recipient:
        greeting_pattern = re.compile(r"\b(dear\s+user|hello\s+user|hi\s+there|valued\s+customer)\b", re.I)
        if greeting_pattern.search(body) and recipient:
            add_finding(findings, "generic_greeting", "medium", "Message uses a generic greeting instead of a personalized one.", 7)

    marketing_hint_hits = sorted({hint for hint in MARKETING_HINTS if hint in body_norm or hint in subject_norm})
    if marketing_hint_hits and "unsubscribe" not in body_norm and "unsubscribe" not in rule_text.lower():
        add_finding(findings, "missing_unsubscribe", "medium", "Marketing language appears but no unsubscribe link was found.", 7)

    repeated_lines = [line.strip() for line in body.splitlines() if line.strip()]
    if len(set(repeated_lines)) and len(repeated_lines) >= 4:
        duplicate_ratio = 1 - (len(set(repeated_lines)) / len(repeated_lines))
        if duplicate_ratio >= 0.4:
            add_finding(findings, "repeated_lines", "medium", "A large portion of the body repeats the same lines.", 8)

    if re.search(r"\b[a-z]{5,}\b(?:\s+\b[a-z]{5,}\b){4,}", body_norm):
        add_finding(findings, "dense_same_style", "low", "Body has long repetitive word sequences.", 4)

    if "from:" in rule_text.lower() and sender:
        sender_domain = sender.split("@")[-1].lower() if "@" in sender else sender.lower()
        if sender_domain and sender_domain not in rule_text.lower():
            add_finding(findings, "sender_review", "low", "Sender details should be checked against your configured rules.", 3)

    score = min(sum(f.points for f in findings), 100)
    if score >= 60:
        level = "high"
    elif score >= 30:
        level = "medium"
    else:
        level = "low"

    summary = []
    if score >= 60:
        summary.append("High risk: fix the flagged issues before sending.")
    elif score >= 30:
        summary.append("Medium risk: review the warnings and retest.")
    else:
        summary.append("Low risk: no major spam signals detected.")

    if not findings:
        summary.append("No obvious rule violations were found.")

    return Report(score=score, level=level, findings=findings, summary=summary)


def parse_attachments(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description="Preflight spam warning checker")
    parser.add_argument("--subject", default="", help="Email subject line")
    parser.add_argument("--body", default="", help="Email body text")
    parser.add_argument("--body-file", type=Path, help="Read body text from a file")
    parser.add_argument("--sender", default="", help="Sender email address")
    parser.add_argument("--recipient", default="", help="Recipient email address")
    parser.add_argument("--html", action="store_true", help="Treat the body as HTML")
    parser.add_argument("--attachments", default="", help="Comma-separated attachment names")
    parser.add_argument("--spf", default="unknown", choices=["pass", "fail", "unknown"], help="SPF authentication status")
    parser.add_argument("--dkim", default="unknown", choices=["pass", "fail", "unknown"], help="DKIM authentication status")
    parser.add_argument("--dmarc", default="unknown", choices=["pass", "fail", "unknown"], help="DMARC authentication status")
    parser.add_argument("--rule-file", type=Path, default=DEFAULT_RULE_FILE, help="Path to rule.txt")
    parser.add_argument("--spam-list-file", type=Path, default=DEFAULT_SPAM_LIST_FILE, help="Path to the spam word list")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")

    args = parser.parse_args()

    body = args.body_file.read_text(encoding="utf-8", errors="ignore") if args.body_file else args.body
    report = analyze_message(
        args.subject,
        body,
        sender=args.sender,
        recipient=args.recipient,
        html=args.html,
        attachments=parse_attachments(args.attachments),
        spf=args.spf,
        dkim=args.dkim,
        dmarc=args.dmarc,
        rule_file=args.rule_file,
        spam_list_file=args.spam_list_file,
    )

    if args.json:
        payload = asdict(report)
        payload["findings"] = [asdict(item) for item in report.findings]
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Risk level: {report.level.upper()} ({report.score}/100)")
    for line in report.summary:
        print(f"- {line}")
    if report.findings:
        print("\nWarnings:")
        for finding in report.findings:
            print(f"- [{finding.severity.upper()}] {finding.message} (+{finding.points})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
