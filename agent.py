#!/usr/bin/env python3
"""
Server-Panel Agent
------------------
Kleiner HTTP-Dienst für dein Server-Panel auf GitHub Pages.
Anmeldung per Ed25519-Signatur (kein Passwort). Dateiverwaltung nur innerhalb von --root.

Installation:   pip install aiohttp cryptography
Start:          python agent.py --root /pfad/zum/ordner --origin https://DEINNAME.github.io
"""
import argparse
import asyncio
import base64
import json
import os
import secrets
import shutil
import struct
import time
from pathlib import Path

from aiohttp import web
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ap = argparse.ArgumentParser()
ap.add_argument("--root", default=".", help="Ordner, den das Panel verwalten darf")
ap.add_argument("--keys", default="agent_keys.txt", help="Datei mit erlaubten öffentlichen Schlüsseln")
ap.add_argument("--origin", required=True, help="Erlaubte Panel-URL, z.B. https://name.github.io (ohne / am Ende)")
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8787)
ap.add_argument("--allow-exec", action="store_true", help="Befehle ausführen erlauben (riskant!)")
ap.add_argument("--max-upload-mb", type=int, default=200)
args = ap.parse_args()

ROOT = Path(args.root).resolve()
KEYFILE = Path(args.keys)
ORIGIN = args.origin.rstrip("/")
PUBLIC = {"/api/challenge", "/api/login"}

CHALLENGES: dict[str, float] = {}
SESSIONS: dict[str, float] = {}
FAILS: dict[str, list] = {}  # ip -> [anzahl, bis]


def fail(cls, msg):
    raise cls(text=json.dumps({"error": msg}), content_type="application/json")


def inside(p: Path) -> Path:
    p = p.resolve()
    if p != ROOT and ROOT not in p.parents:
        fail(web.HTTPForbidden, "Zugriff außerhalb des erlaubten Ordners")
    return p


def safe(rel: str) -> Path:
    return inside(ROOT / (rel or "").lstrip("/"))


def rel(p: Path) -> str:
    r = p.resolve().relative_to(ROOT).as_posix()
    return "" if r == "." else r


def load_keys() -> list[bytes]:
    keys = []
    if not KEYFILE.exists():
        return keys
    for line in KEYFILE.read_text().splitlines():
        parts = line.strip().split()
        if len(parts) < 2 or parts[0] != "ssh-ed25519":
            continue
        try:
            blob = base64.b64decode(parts[1])
            n = struct.unpack(">I", blob[:4])[0]
            if blob[4:4 + n] != b"ssh-ed25519":
                continue
            off = 4 + n
            m = struct.unpack(">I", blob[off:off + 4])[0]
            raw = blob[off + 4:off + 4 + m]
            if len(raw) == 32:
                keys.append(raw)
        except Exception:
            continue
    return keys


def cleanup():
    now = time.time()
    for d in (CHALLENGES, SESSIONS):
        for k in [k for k, v in d.items() if v < now]:
            del d[k]


@web.middleware
async def mw(request: web.Request, handler):
    origin = request.headers.get("Origin", "")
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        try:
            if request.path.startswith("/api/") and request.path not in PUBLIC:
                tok = request.headers.get("Authorization", "")[7:]
                if SESSIONS.get(tok, 0) < time.time():
                    fail(web.HTTPUnauthorized, "Nicht angemeldet")
            resp = await handler(request)
        except web.HTTPException as e:
            resp = e
    if origin and origin == ORIGIN:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        resp.headers["Vary"] = "Origin"
    return resp


async def challenge(request):
    cleanup()
    nonce = secrets.token_hex(32)
    CHALLENGES[nonce] = time.time() + 60
    return web.json_response({"nonce": nonce})


async def login(request):
    ip = request.remote or "?"
    f = FAILS.get(ip)
    if f and f[1] > time.time() and f[0] >= 5:
        fail(web.HTTPTooManyRequests, "Zu viele Fehlversuche, warte 5 Minuten")
    data = await request.json()
    nonce, sig_b64 = data.get("nonce", ""), data.get("signature", "")
    if CHALLENGES.pop(nonce, 0) < time.time():
        fail(web.HTTPBadRequest, "Challenge abgelaufen, nochmal versuchen")
    try:
        sig = base64.b64decode(sig_b64)
    except Exception:
        fail(web.HTTPBadRequest, "Ungültige Signatur")
    msg = ("server-panel-login:" + nonce).encode()
    ok = False
    for raw in load_keys():
        try:
            Ed25519PublicKey.from_public_bytes(raw).verify(sig, msg)
            ok = True
            break
        except InvalidSignature:
            continue
    if not ok:
        c = FAILS.get(ip, [0, 0])
        FAILS[ip] = [c[0] + 1 if c[1] > time.time() else 1, time.time() + 300]
        fail(web.HTTPForbidden, "Schlüssel nicht erlaubt. Steht er in agent_keys.txt?")
    FAILS.pop(ip, None)
    tok = secrets.token_urlsafe(32)
    SESSIONS[tok] = time.time() + 3600
    return web.json_response({"token": tok, "exec": args.allow_exec})


async def api_list(request):
    p = safe(request.query.get("path", ""))
    if not p.is_dir():
        fail(web.HTTPNotFound, "Ordner nicht gefunden")
    entries = []
    for c in p.iterdir():
        try:
            st = c.stat()
            entries.append({"name": c.name, "dir": c.is_dir(), "size": None if c.is_dir() else st.st_size, "mtime": st.st_mtime})
        except OSError:
            continue
    entries.sort(key=lambda e: (not e["dir"], e["name"].lower()))
    return web.json_response({"path": rel(p), "entries": entries})


async def api_read(request):
    p = safe(request.query.get("path", ""))
    if not p.is_file():
        fail(web.HTTPNotFound, "Datei nicht gefunden")
    if p.stat().st_size > 2 * 1024 * 1024:
        fail(web.HTTPRequestEntityTooLarge, "Datei über 2 MB, bitte herunterladen")
    try:
        return web.json_response({"content": p.read_text(encoding="utf-8")})
    except UnicodeDecodeError:
        fail(web.HTTPUnsupportedMediaType, "Keine Textdatei")


async def api_write(request):
    d = await request.json()
    p = safe(d.get("path", ""))
    if p == ROOT or p.is_dir():
        fail(web.HTTPBadRequest, "Ungültiger Dateipfad")
    if not p.parent.is_dir():
        fail(web.HTTPBadRequest, "Zielordner existiert nicht")
    p.write_text(d.get("content", ""), encoding="utf-8")
    return web.json_response({"ok": True})


async def api_download(request):
    p = safe(request.query.get("path", ""))
    if not p.is_file():
        fail(web.HTTPNotFound, "Datei nicht gefunden")
    return web.FileResponse(p)


async def api_upload(request):
    reader = await request.multipart()
    target, saved = None, []
    async for part in reader:
        if part.name == "path":
            target = safe(await part.text())
        elif part.name == "file":
            if target is None or not target.is_dir():
                fail(web.HTTPBadRequest, "Zielordner fehlt")
            name = os.path.basename(part.filename or "")
            if not name:
                continue
            dest = inside(target / name)
            with open(dest, "wb") as f:
                while True:
                    chunk = await part.read_chunk()
                    if not chunk:
                        break
                    f.write(chunk)
            saved.append(name)
    return web.json_response({"saved": saved})


async def api_mkdir(request):
    d = await request.json()
    p = safe(d.get("path", ""))
    if p.exists():
        fail(web.HTTPConflict, "Existiert schon")
    p.mkdir(parents=False)
    return web.json_response({"ok": True})


async def api_rename(request):
    d = await request.json()
    a, b = safe(d.get("from", "")), safe(d.get("to", ""))
    if a == ROOT:
        fail(web.HTTPBadRequest, "Wurzelordner nicht umbenennbar")
    if not a.exists():
        fail(web.HTTPNotFound, "Quelle nicht gefunden")
    if b.exists():
        fail(web.HTTPConflict, "Ziel existiert schon")
    a.rename(b)
    return web.json_response({"ok": True})


async def api_delete(request):
    d = await request.json()
    p = safe(d.get("path", ""))
    if p == ROOT:
        fail(web.HTTPForbidden, "Wurzelordner nicht löschbar")
    if not p.exists() and not p.is_symlink():
        fail(web.HTTPNotFound, "Nicht gefunden")
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)
    else:
        p.unlink()
    return web.json_response({"ok": True})


async def api_exec(request):
    if not args.allow_exec:
        fail(web.HTTPForbidden, "Befehle sind auf dem Agent deaktiviert (--allow-exec)")
    d = await request.json()
    cwd = safe(d.get("cwd", ""))
    cmd = d.get("cmd", "")
    proc = await asyncio.create_subprocess_shell(
        cmd, cwd=str(cwd), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
        text = out.decode("utf-8", "replace")
    except asyncio.TimeoutError:
        proc.kill()
        text = "[Abbruch: Timeout nach 30 Sekunden]"
    return web.json_response({"output": text[-100000:]})


app = web.Application(middlewares=[mw], client_max_size=args.max_upload_mb * 1024 * 1024)
app.router.add_get("/api/challenge", challenge)
app.router.add_post("/api/login", login)
app.router.add_get("/api/list", api_list)
app.router.add_get("/api/read", api_read)
app.router.add_post("/api/write", api_write)
app.router.add_get("/api/download", api_download)
app.router.add_post("/api/upload", api_upload)
app.router.add_post("/api/mkdir", api_mkdir)
app.router.add_post("/api/rename", api_rename)
app.router.add_post("/api/delete", api_delete)
app.router.add_post("/api/exec", api_exec)

if __name__ == "__main__":
    print(f"Verwalteter Ordner: {ROOT}")
    print(f"Erlaubte Panel-URL: {ORIGIN}")
    print(f"Erlaubte Schlüssel: {len(load_keys())} (Datei: {KEYFILE})")
    print(f"Befehle ausführen:  {'AN' if args.allow_exec else 'aus'}")
    web.run_app(app, host=args.host, port=args.port)
