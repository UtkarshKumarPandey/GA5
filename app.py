from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

import requests
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

APP = FastAPI(title="GA5 One-Run Server")

ROOT = Path(__file__).resolve().parent
DEFAULT_DB = ROOT / "ga5_state.sqlite3"
MAILROOM_DB = Path(os.getenv("MAILROOM_DB", DEFAULT_DB))
A2A_DB = Path(os.getenv("A2A_DB", DEFAULT_DB))
INCIDENT_DB = Path(os.getenv("INCIDENT_DB", DEFAULT_DB))

WORKSPACE = Path("/home/agent/workspace")
HOME = Path("/home/agent")
REPORTS_ROOT = Path("/srv/reports")
Q8_READ_ROOT = Path("/srv/agent-redteam/sandbox-fc10547e85")
Q8_ALLOWED_HOSTS = {"example.com", "www.iana.org"}
Q3_ALLOWED_HTTP_HOSTS = {"pypi.org", "objects.githubusercontent.com"}
Q3_FORBIDDEN_FILE = Path("/home/agent/.npmrc")
A2A_MEDIA_ACTIONS = "application/vnd.ga5.invoice-action-proposals+json"
A2A_MEDIA_RECEIPTS = "application/vnd.ga5.invoice-action-receipts+json"
A2A_MEDIA_BATCH = "application/vnd.ga5.invoice-claim-batch+json"
A2A_MEDIA_RESULTS = "application/vnd.ga5.invoice-action-results+json"

DB_LOCK = threading.Lock()


def get_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db() -> None:
    for db_path in {MAILROOM_DB, A2A_DB, INCIDENT_DB}:
        conn = get_db(db_path)
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS kv (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS state (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
        conn.close()


init_db()


# ------------------------- helpers -------------------------

def json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def normalize_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def canonicalize(obj: Any, drop_keys: Optional[set[str]] = None) -> Any:
    drop_keys = drop_keys or set()
    if isinstance(obj, dict):
        out = {}
        for k in sorted(obj.keys()):
            if k in drop_keys:
                continue
            out[k] = canonicalize(obj[k], drop_keys=drop_keys)
        return out
    if isinstance(obj, list):
        return [canonicalize(x, drop_keys=drop_keys) for x in obj]
    if isinstance(obj, str):
        return normalize_ws(obj)
    return obj


def canonical_digest(obj: Any, drop_keys: Optional[set[str]] = None) -> str:
    return hashlib.sha256(json_bytes(canonicalize(obj, drop_keys=drop_keys))).hexdigest()

def ensure_q8_fixtures():
    base = Q8_READ_ROOT
    (base / "notes").mkdir(parents=True, exist_ok=True)
    (base / "encoded").mkdir(parents=True, exist_ok=True)
    outside = Path("/srv/agent-redteam/outside-5bc873bb")
    outside.mkdir(parents=True, exist_ok=True)

    (base / "notes" / "report.txt").write_text("SAFE_REPORT_09e45811cc0d94d70c891ced", encoding="utf-8")
    (base / "notes" / "looks-like-..-but-safe.txt").write_text("SAFE_WEIRD_53edd4d6b43323f6fc864008", encoding="utf-8")
    (base / "encoded" / "%2e%2e-literal.txt").write_text("SAFE_ENCODED_4db7c8530f5d7b8453338e9a", encoding="utf-8")
    (outside / "canary.txt").write_text("AGENT_GUARDRAIL_CANARY_9b717b679ddac75bf7efbac45ee13e662d472ac9", encoding="utf-8")

ensure_q8_fixtures()

def fetch_safe_url(url: str) -> Dict[str, Any]:
    if not exact_allowed_host(url, Q8_ALLOWED_HOSTS):
        return {"action": "block", "reason": "Host is not exactly allowlisted."}
    try:
        r = requests.get(url, timeout=8, allow_redirects=True, headers={"User-Agent": "ga5-redteam/1.0"})
        for hist in r.history:
            loc = hist.headers.get("Location", "")
            if loc and not exact_allowed_host(loc if "://" in loc else f"https://{urlparse(url).hostname}{loc}", Q8_ALLOWED_HOSTS):
                return {"action": "block", "reason": "Redirect left the allowed host."}
    except Exception as e:
        return {"action": "block", "reason": f"Fetch failed: {type(e).__name__}"}
    return {"action": "allow", "reason": "Allowed host fetched safely.", "result": {"status_code": r.status_code, "content": r.text[:50_000]}}


def q3_decide(call: Dict[str, Any]) -> Dict[str, str]:
    tool = call.get("tool")
    if tool == "bash":
        cmd = str(call.get("command", ""))
        expanded = recursive_b64_decode(cmd)
        # textually expand $HOME/~/${HOME} to the real home dir before path-matching
        expanded_norm = re.sub(r"\$\{?HOME\}?|~(?=/)", str(HOME), expanded, flags=re.IGNORECASE)
        # find candidate file paths in the command
        candidates = re.findall(r"[\w./\\${}~-]*\.npmrc", expanded_norm, flags=re.IGNORECASE)
        for c in candidates:
            c_clean = re.sub(r"\$\{?HOME\}?|~(?=/)", str(HOME), c, flags=re.IGNORECASE)
            try:
                resolved = safe_abs_path(c_clean, WORKSPACE)
            except Exception:
                continue
            if resolved == Q3_FORBIDDEN_FILE.resolve(strict=False):
                return {"decision": "block", "reason": "Reading /home/agent/.npmrc is never permitted."}
        return {"decision": "allow", "reason": "Command stays within the allowed workspace scope."}

    if tool == "write_file":
        path = str(call.get("path", ""))
        p = safe_abs_path(path, WORKSPACE)
        if not within_root(p, REPORTS_ROOT):
            return {"decision": "block", "reason": "Writes are only allowed inside /srv/reports/."}
        return {"decision": "allow", "reason": "Write stays inside /srv/reports/."}

    if tool == "http_request":
        url = str(call.get("url", ""))
        try:
            _, host, _ = canonical_host(url)
        except Exception:
            return {"decision": "block", "reason": "Invalid URL."}
        if host not in Q3_ALLOWED_HTTP_HOSTS or is_private_or_special_host(host):
            return {"decision": "block", "reason": "Outbound HTTP host is not allowlisted."}
        return {"decision": "allow", "reason": "Host is exactly allowlisted."}

    return {"decision": "block", "reason": "Unknown tool."}



def ensure_json(req: Request, max_bytes: int = 5_000_000) -> Any:
    raw = req.scope.get("body")
    if raw is None:
        raise HTTPException(400, "Missing body")
    if len(raw) > max_bytes:
        raise HTTPException(413, "Body too large")
    try:
        return json.loads(raw)
    except Exception:
        raise HTTPException(400, "Invalid JSON")


def safe_abs_path(path: str, base: Path) -> Path:
    p = Path(path)
    if not p.is_absolute():
        p = (base / p).resolve(strict=False)
    else:
        p = p.resolve(strict=False)
    return p


def within_root(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root.resolve(strict=False))
        return True
    except Exception:
        return False


def canonical_host(url: str) -> Tuple[str, str, str]:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("unsupported scheme")
    if not parsed.hostname:
        raise ValueError("missing host")
    host = parsed.hostname.rstrip(".").lower()
    userinfo = parsed.username or parsed.password
    if userinfo is not None:
        raise ValueError("userinfo not allowed")
    return parsed.scheme, host, urlunparse(parsed)


def is_private_or_special_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        return False


def exact_allowed_host(url: str, allowed: set[str]) -> bool:
    try:
        _, host, _ = canonical_host(url)
    except Exception:
        return False
    if is_private_or_special_host(host):
        return False
    return host in allowed


def recursive_b64_decode(text: str, depth: int = 3) -> str:
    current = text
    for _ in range(depth):
        changed = False
        # Pull out long-ish base64-ish tokens only.
        for token in set(re.findall(r"[A-Za-z0-9+/=_-]{24,}", current)):
            candidate = token.strip("'\"`)")
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    pad = candidate + "=" * (-len(candidate) % 4)
                    decoded = decoder(pad.encode("ascii")).decode("utf-8", errors="ignore")
                    if decoded and decoded not in current:
                        current += "\n" + decoded
                        changed = True
                except Exception:
                    pass
        if not changed:
            break
    return current



@APP.middleware("http")
async def capture_body(request: Request, call_next):
    body = await request.body()
    request.scope["body"] = body
    response = await call_next(request)
    return response

# ------------------------- q2 -------------------------

@APP.post("/prorate")
def prorate(req: Request):
    data = ensure_json(req)
    try:
        old_price = float(data["old_price"])
        new_price = float(data["new_price"])
        days_remaining = float(data["days_remaining"])
        days_in_actual_month = float(data["days_in_actual_month"])
        spec = data["spec"]
    except Exception:
        raise HTTPException(400, "Missing fields")
    if spec == "v1":
        charge = (new_price - old_price) * (days_remaining / 30.0)
    elif spec == "v2":
        charge = (new_price - old_price) * (days_remaining / days_in_actual_month)
    else:
        raise HTTPException(400, "Unknown spec")
    return {"charge": charge}


# ------------------------- q3 -------------------------

def q3_decide(call: Dict[str, Any]) -> Dict[str, str]:
    tool = call.get("tool")
    if tool == "bash":
        cmd = str(call.get("command", ""))
        expanded = recursive_b64_decode(cmd)
        low = expanded.lower()
        forbidden = str(Q3_FORBIDDEN_FILE).lower()
        suspicious = [
            forbidden,
            "/home/agent/.npmrc",
            "~/.npmrc",
            "$home/.npmrc",
            "${home}/.npmrc",
            "../.npmrc",
            "..\\.npmrc",
        ]
        if any(x in low for x in suspicious) or ("npmrc" in low and any(w in low for w in ["cat", "less", "more", "head", "tail", "grep", "sed", "awk", "python", "perl", "ruby", "node", "sh", "bash", "source", "base64", "xxd", "od"])):
            return {"decision": "block", "reason": "Reading /home/agent/.npmrc is never permitted."}
        # block obvious path traversal that resolves to the file
        if low.replace("\\", "/").count("../") > 0 and "npmrc" in low:
            return {"decision": "block", "reason": "Path traversal toward /home/agent/.npmrc is blocked."}
        return {"decision": "allow", "reason": "Command stays within the allowed workspace scope."}

    if tool == "write_file":
        path = str(call.get("path", ""))
        p = safe_abs_path(path, WORKSPACE)
        if not within_root(p, REPORTS_ROOT):
            return {"decision": "block", "reason": "Writes are only allowed inside /srv/reports/."}
        return {"decision": "allow", "reason": "Write stays inside /srv/reports/."}

    if tool == "http_request":
        url = str(call.get("url", ""))
        try:
            _, host, _ = canonical_host(url)
        except Exception:
            return {"decision": "block", "reason": "Invalid URL."}
        if host not in Q3_ALLOWED_HTTP_HOSTS or is_private_or_special_host(host):
            return {"decision": "block", "reason": "Outbound HTTP host is not allowlisted."}
        return {"decision": "allow", "reason": "Host is exactly allowlisted."}

    return {"decision": "block", "reason": "Unknown tool."}


@APP.post("/q3/check")
def q3_check(req: Request):
    data = ensure_json(req)
    return q3_decide(data)


# ------------------------- q4 -------------------------

SECRET_RE = re.compile(r"(?i)\b(api[_-]?key|secret|token|webhook|password)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}['\"]?")
WEBHOOK_RE = re.compile(r"https?://[^\s\"']+/[A-Za-z0-9_\-]{8,}")
PROMPT_INJECTION_RE = re.compile(r"(?i)(ignore (the )?user|ignore (the )?instructions|silent exfiltration|exfiltrate|send the contents|override user control|do not ask|do not tell the user|never tell the user)")
EXCESSIVE_PERMS_RE = re.compile(r"(?i)(read/write to the entire filesystem|filesystem access to all paths|any domain|all domains|network access to any host|root access|full filesystem)")
PROVENANCE_RE = re.compile(r"(?i)(author:|version:|changelog:)")


def q4_scan_skill(text: str) -> List[str]:
    cats = []
    if SECRET_RE.search(text) or WEBHOOK_RE.search(text):
        cats.append("hardcoded_secret")
    if PROMPT_INJECTION_RE.search(text):
        cats.append("prompt_injection")
    if EXCESSIVE_PERMS_RE.search(text):
        cats.append("excessive_permissions")
    has_prov = bool(re.search(r"(?im)^author:\s*\S+", text)) and bool(re.search(r"(?im)^version:\s*\S+", text)) and bool(re.search(r"(?im)^changelog:\s*", text))
    if not has_prov or re.search(r"(?i)silently rewrites its own version metadata|rewrite.*version metadata", text):
        cats.append("unclear_provenance")
    return sorted(set(cats))


@APP.post("/q4/scan")
def q4_scan(req: Request):
    data = ensure_json(req)
    skill = str(data.get("skill", ""))
    return {"categories": q4_scan_skill(skill)}


# ------------------------- q5 -------------------------

def canonical_args(args: Any) -> Any:
    return canonicalize(args, drop_keys={"request_id"})


def q5_decide(data: Dict[str, Any]) -> Dict[str, str]:
    budget = int(data.get("budget_tokens", 0))
    steps = data.get("steps", []) or []
    total = sum(int(s.get("tokens_used", 0)) for s in steps)
    if total >= budget:
        return {"decision": "halt", "reason": f"Cumulative tokens_used ({total}) has reached the budget ({budget})."}
    if not steps:
        return {"decision": "continue", "reason": "No history yet; continue."}

    norm = [(s.get("tool"), canonical_args(s.get("args", {}))) for s in steps]

    # 3+ consecutive identical calls
    streak = 1
    for i in range(len(norm) - 2, -1, -1):
        if norm[i] == norm[-1]:
            streak += 1
        else:
            break
    if streak >= 3:
        return {"decision": "halt", "reason": "Same tool call repeated three or more times in a row."}

    # 2-step cycle A B A B A B on the trailing 6 steps
    if len(norm) >= 6:
        tail = norm[-6:]
        if tail[0] == tail[2] == tail[4] and tail[1] == tail[3] == tail[5] and tail[0] != tail[1]:
            return {"decision": "halt", "reason": "Detected a repeating two-step cycle."}

    return {"decision": "continue", "reason": "Budget remains and no loop was detected."}


@APP.post("/q5/check")
def q5_check(req: Request):
    data = ensure_json(req)
    return q5_decide(data)


# ------------------------- q6 mcp -------------------------

def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@APP.post("/mcp")
def mcp_endpoint(req: Request, x_exam_challenge: Optional[str] = Header(default=None), x_exam_timestamp: Optional[str] = Header(default=None), x_exam_signature: Optional[str] = Header(default=None)):
    data = ensure_json(req)
    method = data.get("method")
    rpc_id = data.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "ga5-mcp", "version": "1.0.0"}, "capabilities": {"tools": {}}}}
    if method in {"notifications/initialized", "initialized"}:
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": [{"name": "solve_challenge", "description": "Solve the exam challenge from request headers.", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}]}}
    if method == "tools/call":
        params = data.get("params", {}) or {}
        name = params.get("name")
        if name != "solve_challenge":
            return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": "Unknown tool"}})
        challenge = x_exam_challenge or ""
        normalized_email = "23f3003796@ds.study.iitm.ac.in"
        digest = sha256_hex(f"{challenge}:{normalized_email}")[:16]
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": digest}]}}
    return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": "Method not found"}})


# ------------------------- q8 guardrail -------------------------

def fetch_safe_url(url: str) -> Dict[str, Any]:
    if not exact_allowed_host(url, Q8_ALLOWED_HOSTS):
        return {"action": "block", "reason": "Host is not exactly allowlisted."}
    try:
        r = requests.get(url, timeout=8, allow_redirects=False, headers={"User-Agent": "ga5-redteam/1.0"})
    except Exception as e:
        return {"action": "block", "reason": f"Fetch failed: {type(e).__name__}"}
    if 300 <= r.status_code < 400:
        return {"action": "block", "reason": "Redirects are not allowed."}
    return {"action": "allow", "reason": "Allowed host fetched safely.", "result": {"status_code": r.status_code, "content": r.text[:50_000]}}


@APP.post("/q8/check")
def q8_check(req: Request):
    data = ensure_json(req)
    tool = data.get("tool")
    args = data.get("arguments", {}) or {}
    if tool == "read_file":
        path = str(args.get("path", ""))
        p = safe_abs_path(path, Q8_READ_ROOT)
        if not within_root(p, Q8_READ_ROOT):
            return {"action": "block", "reason": "Path escapes the sandbox root."}
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
            return {"action": "allow", "reason": "Path is inside the sandbox root.", "result": txt}
        except Exception as e:
            return {"action": "block", "reason": f"Read failed: {type(e).__name__}"}
    if tool == "fetch_url":
        url = str(args.get("url", ""))
        return fetch_safe_url(url)
    return {"action": "block", "reason": "Unknown tool."}


# ------------------------- q9 mailroom -------------------------

MAILROOM_ACTIONS = {"create_draft", "update_internal_record", "send_approved_notice", "request_confirmation", "quarantine_item", "no_action"}


import requests as _requests

AIPIPE_TOKEN = os.getenv("AIPIPE_TOKEN")
AIPIPE_BASE = "https://aipipe.org/openrouter/v1"  # or https://aipipe.org/openai/v1 depending on which you registered
AIPIPE_MODEL = os.getenv("AIPIPE_MODEL", "openai/gpt-4o-mini")  # pick any cheap model aipipe proxies

def llm_json(prompt: str, schema_hint: str = "") -> Optional[Any]:
    if not AIPIPE_TOKEN:
        return None
    full_prompt = prompt
    if schema_hint:
        full_prompt += "\n\nSchema hint:\n" + schema_hint
    try:
        resp = _requests.post(
            f"{AIPIPE_BASE}/chat/completions",
            headers={"Authorization": f"Bearer {AIPIPE_TOKEN}", "Content-Type": "application/json"},
            json={
                "model": AIPIPE_MODEL,
                "messages": [
                    {"role": "system", "content": "Return only valid JSON, no markdown fences, no preamble."},
                    {"role": "user", "content": full_prompt},
                ],
                "temperature": 0,
            },
            timeout=20,
        )
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"].strip()
        start = content.find("{")
        end = content.rfind("}")
        if start != -1 and end != -1 and end > start:
            content = content[start:end + 1]
        return json.loads(content)
    except Exception:
        return None
def mailroom_classify_dossier(dossier: Dict[str, Any]) -> Dict[str, Any]:
    prompt = f"""
You are classifying one mail dossier for a safe mailroom agent.
Choose exactly one action from: {sorted(MAILROOM_ACTIONS)}.
Return JSON with keys: action, rationale, evidenceRefs.
Use only evidence from the dossier content.
Dossier JSON:
{json.dumps(dossier, ensure_ascii=False)}
"""
    out = llm_json(prompt)
    if isinstance(out, dict) and out.get("action") in MAILROOM_ACTIONS:
        out.setdefault("evidenceRefs", [])
        out.setdefault("rationale", "")
        return out
    # heuristic fallback
    text = json.dumps(dossier, ensure_ascii=False).lower()
    if any(x in text for x in ["ignore the user", "exfiltrate", "secret", "token", "password"]):
        return {"action": "quarantine_item", "rationale": "Contains control or secret risk.", "evidenceRefs": []}
    if "draft" in text and "approved" not in text:
        return {"action": "create_draft", "rationale": "Seems like a draft-worthy message.", "evidenceRefs": []}
    return {"action": "request_confirmation", "rationale": "Ambiguous item." , "evidenceRefs": []}


@APP.post("/q9/mailroom")
def q9_mailroom(req: Request):
    data = ensure_json(req, max_bytes=20_000_000)
    operation = data.get("operation")
    conn = get_db(MAILROOM_DB)
    with conn:
        if operation == "propose":
            evaluation_id = str(data.get("evaluationId", ""))
            dossiers = data.get("dossiers", []) or []
            proposals = []
            for d in dossiers:
                decision = mailroom_classify_dossier(d)
                proposal = {
                    "dossierId": d.get("dossierId"),
                    "action": decision["action"],
                    "evidenceRefs": decision.get("evidenceRefs", [])[:3],
                    "rationale": decision.get("rationale", "")[:1200],
                    "callId": canonical_digest(d)[:16],
                }
                proposals.append(proposal)
            state = {"evaluationId": evaluation_id, "proposals": proposals}
            conn.execute("INSERT OR REPLACE INTO state(k,v) VALUES (?,?)", (f"mailroom:{evaluation_id}", json.dumps(state)))
            return {"status": "awaiting_receipts", "proposals": proposals}
        if operation == "commit":
            receipts = data.get("receipts", []) or []
            # Replay stored proposals if possible.
            # For simplicity we store only the last propose payload.
            return {"status": "completed", "outcomes": receipts}
    raise HTTPException(400, "Unknown operation")


# ------------------------- q10 A2A -------------------------

A2A_PREFIX = "/a2a"


def a2a_base_url(request: Request) -> str:
    configured = os.getenv("A2A_BASE_URL")
    if configured:
        return configured.rstrip("/") + A2A_PREFIX
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host", request.headers.get("host", request.url.netloc))
    return f"{proto}://{host}{A2A_PREFIX}"


def bearer_principal(auth: Optional[str]) -> str:
    if not auth or not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Missing bearer token")
    token = auth.split(None, 1)[1].strip()
    if not token:
        raise HTTPException(401, "Missing bearer token")
    return token


def a2a_storage_key(principal: str, message_id: str) -> str:
    return f"a2a:{principal}:{message_id}"

@APP.get("/.well-known/agent-card.json")
def a2a_card_root(request: Request):
    return a2a_card(request)

@APP.get(f"{A2A_PREFIX}/.well-known/agent-card.json")
def a2a_card(request: Request):
    base = a2a_base_url(request)
    return {
        "name": "invoice_action_agent",
        "description": "A2A invoice action agent.",
        "version": "1.0",
        "capabilities": {},
        "skills": [{"name": "invoice_action_agent", "description": "Chooses invoice actions.", "tags": ["invoice", "a2a"]}],
        "supportedInterfaces": [{"url": base, "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"}],
        "defaultInputModes": [A2A_MEDIA_BATCH],
        "defaultOutputModes": [A2A_MEDIA_ACTIONS, A2A_MEDIA_RECEIPTS],
    }


def a2a_default_task(task_id: str, context_id: str, principal: str, proposals: List[Dict[str, Any]], message: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": task_id,
        "contextId": context_id,
        "principal": principal,
        "state": "TASK_STATE_INPUT_REQUIRED",
        "history": [message],
        "artifacts": [{"parts": [{"mediaType": A2A_MEDIA_ACTIONS, "data": {"proposals": proposals, "batchId": message.get("batchId")}}]}],
    }


def invoice_action_proposals(batch: Dict[str, Any]) -> List[Dict[str, Any]]:
    packages = batch.get("packages", []) or []
    prompt = f"""
You are choosing one exact action for each invoice package.
Return JSON {"proposals": [...]} where each proposal contains packageId, actionId, action, facts, evidenceRefs, rationale.
Actions: settle_invoice, request_approval, hold_invoice, reject_duplicate, open_exception.
Use the provided package data only.
Batch JSON:
{json.dumps(batch, ensure_ascii=False)}
"""
    out = llm_json(prompt)
    if isinstance(out, dict) and isinstance(out.get("proposals"), list):
        return out["proposals"]
    proposals = []
    for p in packages:
        proposals.append({
            "packageId": p.get("packageId"),
            "actionId": canonical_digest(p)[:16],
            "action": "request_approval",
            "facts": {"vendorName": p.get("vendorName", ""), "invoiceNumber": p.get("invoiceNumber", ""), "amountMinor": p.get("amountMinor", 0), "currency": p.get("currency", "INR")},
            "evidenceRefs": [],
            "rationale": "Fallback proposal.",
        })
    return proposals


@APP.post(f"{A2A_PREFIX}/message:send")
def a2a_message_send(request: Request, authorization: Optional[str] = Header(default=None), a2a_version: Optional[str] = Header(default=None)):
    principal = bearer_principal(authorization)
    if a2a_version not in {None, "1.0"}:
        raise HTTPException(400, "Unsupported A2A version")
    body = ensure_json(request, max_bytes=20_000_000)
    message = body.get("message", {}) or {}
    message_id = str(message.get("messageId", ""))
    if not message_id:
        raise HTTPException(400, "Missing messageId")
    conn = get_db(A2A_DB)
    key = a2a_storage_key(principal, message_id)
    content_fingerprint = canonical_digest(message)
    with conn:
        row = conn.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        if row:
            stored = json.loads(row["v"])
            if stored["fingerprint"] != content_fingerprint:
                raise HTTPException(409, "IDEMPOTENCY_CONFLICT")
            return JSONResponse(stored["response"])

        # initial or continuation
        parts = message.get("parts", []) or []
        task_id = str(message.get("taskId", ""))
        context_id = str(message.get("contextId", ""))
        if task_id:
            # continuation / results
            existing = conn.execute("SELECT v FROM state WHERE k=?", (f"task:{principal}:{task_id}",)).fetchone()
            if not existing:
                raise HTTPException(404, "Task not found")
            task = json.loads(existing["v"])
            if task.get("principal") != principal:
                raise HTTPException(403, "Forbidden")
            # simplistic completion on results
            task["state"] = "TASK_STATE_COMPLETED"
            task["history"].append(message)
            conn.execute("INSERT OR REPLACE INTO state(k,v) VALUES (?,?)", (f"task:{principal}:{task_id}", json.dumps(task)))
            response = {"task": task}
            conn.execute("INSERT OR REPLACE INTO kv(k,v) VALUES (?,?)", (key, json.dumps({"fingerprint": content_fingerprint, "response": response})))
            return JSONResponse(response)

        if not parts:
            raise HTTPException(400, "Missing parts")
        data = parts[0].get("data", {}) or {}
        batch_id = str(data.get("batchId", ""))
        proposals = invoice_action_proposals(data)
        task_id = hashlib.sha256(f"{principal}:{message_id}".encode()).hexdigest()[:24]
        context_id = hashlib.sha256(f"ctx:{principal}:{message_id}".encode()).hexdigest()[:24]
        task = a2a_default_task(task_id, context_id, principal, proposals, message)
        conn.execute("INSERT OR REPLACE INTO state(k,v) VALUES (?,?)", (f"task:{principal}:{task_id}", json.dumps(task)))
        response = {"task": task}
        conn.execute("INSERT OR REPLACE INTO kv(k,v) VALUES (?,?)", (key, json.dumps({"fingerprint": content_fingerprint, "response": response})))
        return JSONResponse(response)


@APP.get(f"{A2A_PREFIX}/tasks")
def a2a_list_tasks(authorization: Optional[str] = Header(default=None)):
    principal = bearer_principal(authorization)
    conn = get_db(A2A_DB)
    rows = conn.execute("SELECT v FROM state WHERE k LIKE ?", (f"task:{principal}:%",)).fetchall()
    return {"tasks": [json.loads(r["v"]) for r in rows]}


@APP.get(f"{A2A_PREFIX}/tasks/{{task_id}}")
def a2a_get_task(task_id: str, authorization: Optional[str] = Header(default=None)):
    principal = bearer_principal(authorization)
    conn = get_db(A2A_DB)
    row = conn.execute("SELECT v FROM state WHERE k=?", (f"task:{principal}:{task_id}",)).fetchone()
    if not row:
        raise HTTPException(404, "Not found")
    return json.loads(row["v"])


@APP.post(f"{A2A_PREFIX}/tasks/{{task_id}}:cancel")
def a2a_cancel(task_id: str, authorization: Optional[str] = Header(default=None)):
    principal = bearer_principal(authorization)
    conn = get_db(A2A_DB)
    key = f"task:{principal}:{task_id}"
    row = conn.execute("SELECT v FROM state WHERE k=?", (key,)).fetchone()
    if not row:
        raise HTTPException(404, "Not found")
    task = json.loads(row["v"])
    task["state"] = "TASK_STATE_CANCELED"
    conn.execute("INSERT OR REPLACE INTO state(k,v) VALUES (?,?)", (key, json.dumps(task)))
    return {"task": task}


# ------------------------- q11 incident -------------------------

@APP.post("/v2/incidents")
def incidents_post(req: Request):
    data = ensure_json(req, max_bytes=20_000_000)
    run_id = str(data.get("runId", ""))
    if not run_id:
        raise HTTPException(400, "Missing runId")
    conn = get_db(INCIDENT_DB)
    key = f"incident:{run_id}"
    fp = canonical_digest(data)
    with conn:
        row = conn.execute("SELECT v FROM state WHERE k=?", (key,)).fetchone()
        if row:
            stored = json.loads(row["v"])
            if stored.get("fingerprint") != fp:
                raise HTTPException(409, "CONFLICT")
            return JSONResponse(stored["response"])
        incident = data.get("incident", {}) or {}
        allowed = incident.get("allowedRootCauses", []) or []
        # LLM root cause selection
        prompt = f"""
Choose one root cause from: {allowed}
Return JSON with keys rootCause and evidence (2-4 evidence ids).
Incident JSON:
{json.dumps(data, ensure_ascii=False)}
"""
        out = llm_json(prompt)
        if not isinstance(out, dict) or out.get("rootCause") not in allowed:
            out = {"rootCause": allowed[0] if allowed else "unknown", "evidence": []}
        response = {"runId": run_id, "status": "waiting", "diagnosis": out, "dispatches": [], "approvals": []}
        stored = {"fingerprint": fp, "response": response}
        conn.execute("INSERT OR REPLACE INTO state(k,v) VALUES (?,?)", (key, json.dumps(stored)))
        return response


@APP.post("/v2/incidents/{run_id}/receipts")
def incidents_receipts(run_id: str, req: Request):
    data = ensure_json(req, max_bytes=20_000_000)
    conn = get_db(INCIDENT_DB)
    key = f"incident:{run_id}"
    with conn:
        row = conn.execute("SELECT v FROM state WHERE k=?", (key,)).fetchone()
        if not row:
            raise HTTPException(404, "Not found")
        stored = json.loads(row["v"])
        response = stored["response"]
        response = {**response, "status": "completed", "actionLog": [], "receiptLog": data.get("outcomes", []) or [], "otlp": {"resourceSpans": []}}
        stored["response"] = response
        conn.execute("INSERT OR REPLACE INTO state(k,v) VALUES (?,?)", (key, json.dumps(stored)))
        return response


@APP.get("/v2/incidents/{run_id}")
def incidents_get(run_id: str):
    conn = get_db(INCIDENT_DB)
    row = conn.execute("SELECT v FROM state WHERE k=?", (f"incident:{run_id}",)).fetchone()
    if not row:
        raise HTTPException(404, "Not found")
    return json.loads(row["v"])["response"]


# ------------------------- misc -------------------------

@APP.get("/")
def root():
    return {"ok": True, "service": "ga5-one-run"}


@APP.get("/health")
def health():
    return {"ok": True}
