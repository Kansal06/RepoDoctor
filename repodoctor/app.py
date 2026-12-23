"""HTTP routes, request guards and static files. The only module that knows FastAPI."""

from __future__ import annotations

import json
import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Query, Request, Response
from fastapi import Path as PathParam
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException

from . import __version__, github_url, key, redact, rules, summary
from .checks import osv
from .db import Database
from .fix import Fixer
from .models import CATEGORIES, SEVERITIES, ScanError, Status, Target
from .safety import clamav
from .worker import Worker

log = logging.getLogger("repodoctor")
PORT = 8765
HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
Id = Annotated[int, PathParam(ge=1, le=2**62)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]
Text = Annotated[str | None, Query(max_length=200)]


class NewScan(BaseModel):
    url: str


class NewKey(BaseModel):
    key: str = Field(max_length=1000)


class Files(StaticFiles):
    def lookup_path(self, path: str):
        try:
            return super().lookup_path(path)
        except OSError:  # a name Windows does not allow is simply not there
            return "", None


def error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status)


def missing() -> JSONResponse:
    return error(404, "scan_not_found", "This scan does not exist. It may have been removed.")


def create_app(db: Database, worker: Worker, frontend: Path | None) -> FastAPI:
    fixer = Fixer(worker)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        worker.start()
        yield
        fixer.stop()
        worker.stop()

    app = FastAPI(
        title="RepoDoctor", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan,
        # Nothing leaves this computer, whatever OTEL_ variables are set.
        telemetry={"auto_configure": False, "tracing": False, "metrics": False, "logs": False},
    )

    _guard(app)
    _scans(app, db, worker)
    _problems(app, db)
    _fixes(app, db, fixer)
    _repositories(app, db, worker, fixer)
    _key(app)
    _status(app, worker)
    if frontend and frontend.is_dir():
        app.mount("/", Files(directory=frontend, html=True))
    return app


def _guard(app: FastAPI) -> None:
    """Who may send requests, and what an error looks like."""
    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Any website can send requests to a local server. An unknown Host means DNS rebinding, and a
        # custom header cannot be sent cross-site without a CORS permission that we never give.
        if request.headers.get("host") not in HOSTS:
            return error(400, "bad_host", "Open RepoDoctor at http://127.0.0.1:8765.")
        if request.method not in ("GET", "HEAD") and request.headers.get("x-repodoctor") != "1":
            return error(403, "forbidden", "This request did not come from RepoDoctor.")
        # Even a GET can start programs. Browsers say where a request comes from; other clients send nothing.
        if request.scope["path"].startswith("/api/") and request.headers.get("sec-fetch-site", "none") not in (
                "same-origin", "none"):
            return error(403, "forbidden", "This request did not come from RepoDoctor.")
        try:
            response = await call_next(request)
        except Exception as exc:
            ref = uuid.uuid4().hex[:8]
            log.error("request failed, reference %s: %s", ref, type(exc).__name__)
            response = error(500, "internal_error", f"Something went wrong. Look for {ref} in RepoDoctor's log.")
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, __: RequestValidationError):
        return error(422, "invalid_request", "This request is not valid.")  # never echo the input

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException):
        return error(exc.status_code, "not_found" if exc.status_code == 404 else "http_error",
                     "There is nothing at this address." if exc.status_code == 404 else "This request is not allowed.")


def _scans(app: FastAPI, db: Database, worker: Worker) -> None:
    @app.post("/api/scans", status_code=202)
    def create(body: NewScan, response: Response):
        try:
            target = github_url.parse(body.url)
            if any(redact.looks_secret(p) for p in (target.owner, target.repo, target.requested_ref or "")):
                raise ScanError("invalid_url", "This address looks like it contains a secret, so it was not saved.")
            scan, created = db.create_scan(target, worker.checks, __version__, rules.VERSION)
        except ScanError as exc:
            return error(429 if exc.code == "queue_full" else 422, exc.code, exc.message)
        worker.notify()
        if not created:
            response.status_code = 200
        return describe(db, scan)

    @app.get("/api/scans/{scan}")
    def read(scan: Id):
        return describe(db, scan) or missing()

    @app.post("/api/scans/{scan}/cancel")
    def cancel(scan: Id):
        if db.scan(scan) is None:
            return missing()
        worker.cancel(scan)
        return describe(db, scan)


def _problems(app: FastAPI, db: Database) -> None:
    @app.get("/api/scans/{scan}/groups")
    def groups(scan: Id, limit: Limit = 50, offset: Offset = 0, check: Text = None, category: Text = None,
               severity: Text = None, q: Text = None):
        row = db.scan(scan)
        if row is None:
            return missing()
        items, total, filtered = db.groups(scan, limit, offset, check=check, category=category,
                                           severity=severity, q=q)
        return {
            "items": [{**dict(g), "details": json.loads(g["details"]), "why": rules.why(g["rule_id"], g["severity"])}
                      for g in items],
            "group_total": total, "filtered_total": filtered, **_totals(db, row),
        }

    @app.get("/api/scans/{scan}/steps")
    def steps(scan: Id, limit: Limit = 50, offset: Offset = 0, key: Text = None):
        if db.scan(scan) is None:
            return missing()
        items, total, findings = db.steps(scan, limit, offset, key)
        return {"items": [_step(s) for s in items], "total": total, "filtered_total": findings}

    @app.get("/api/scans/{scan}/history")
    def history(scan: Id):
        if db.scan(scan) is None:
            return missing()
        return {"items": [{**dict(s), "severities": json.loads(s["severities"] or "{}")} for s in db.history(scan)]}

    @app.get("/api/scans/{scan}/findings")
    def findings(scan: Id, limit: Limit = 50, offset: Offset = 0, group: Text = None, check: Text = None,
                 category: Text = None, severity: Text = None, q: Text = None,
                 id: Annotated[int | None, Query(ge=1, le=2**62)] = None, step: Text = None):
        row = db.scan(scan)
        if row is None:
            return missing()
        items, total = db.findings(scan, limit, offset, group=group, check=check, category=category,
                                   severity=severity, q=q, id=id, step=step)
        return {"items": [_finding(f, row) for f in items], "filtered_total": total, **_totals(db, row)}


def _fixes(app: FastAPI, db: Database, fixer: Fixer) -> None:
    @app.post("/api/scans/{scan}/fix", status_code=202)
    def start_fix(scan: Id):
        row = db.scan(scan)
        if row is None:
            return missing()
        if row["state"] != "completed" or not db.fixable(scan):
            return error(409, "nothing_to_fix", "This report has no problem that RepoDoctor can fix.")
        try:
            view = fixer.start(row)
        except ScanError as exc:
            return error(409, exc.code, exc.message)
        if db.scan(scan) is None:  # deleted at the same moment
            fixer.forget(row["repository_id"])
            return missing()
        return view

    @app.get("/api/scans/{scan}/fix")
    def read_fix(scan: Id):
        if db.scan(scan) is None:
            return missing()
        job = fixer.job(scan)
        return job.view() if job else {"state": "none", "stage": None, "error": None, "result": None}

    @app.get("/api/scans/{scan}/fix/files")
    def fixed_files(scan: Id):
        job = fixer.job(scan) if db.scan(scan) else None
        if not job or not job.result or not job.result["files"]:
            return error(404, "fix_not_found", "These files are no longer kept. Press Fix again.")
        return Response(job.archive, media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{job.name}-fixed-files.zip"'})


def _repositories(app: FastAPI, db: Database, worker: Worker, fixer: Fixer) -> None:
    @app.get("/api/repositories")
    def repositories():
        return {"items": [
            {"id": r["id"], "owner": r["owner"], "name": r["name"], "scan": {
                "id": r["scan_id"], "state": r["state"], "branch": r["branch"], "created_at": r["created_at"],
                "finished_at": r["finished_at"], "severities": json.loads(r["severities"] or "null"), "gaps": r["gaps"],
                "checked": bool(r["checked"]), "score": r["score"],
            }} for r in db.repositories()
        ]}

    @app.delete("/api/repositories/{repository}", status_code=204)
    def remove(repository: Id):
        outcome = db.delete_repository(repository)
        if outcome == "active":
            return error(409, "scan_active", "This repository is being scanned. Cancel the scan first.")
        if outcome == "missing":
            return error(404, "repository_not_found", "This repository has already been removed.")
        fixer.forget(repository)
        if db.log_dirty:
            worker.notify()
        return Response(status_code=204)


def _key(app: FastAPI) -> None:
    @app.get("/api/key")
    def read_key():
        return key.view()

    @app.put("/api/key")
    def save_key(body: NewKey):
        try:
            return key.save(body.key)
        except ScanError as exc:
            return error(422, exc.code, exc.message)

    @app.delete("/api/key", status_code=204)
    def delete_key():
        try:
            key.delete()
        except ScanError as exc:
            return error(500, exc.code, exc.message)
        return Response(status_code=204)


def _status(app: FastAPI, worker: Worker) -> None:
    @app.get("/api/status")
    def status():
        tools = []
        for c in worker.checks:
            probe = c.probe()
            tools.append({"check": c.key, "label": c.label, "tool": c.tool, "found": probe.version is not None,
                          "version": probe.version, "reason": probe.reason})
        git = worker.tools.git is not None
        tools.append({"check": None, "label": "Download", "tool": "Git", "found": git, "version": None,
                      "reason": None if git else "Git is not installed on this computer."})
        virus = clamav.probe(worker.tools.clamscan)
        tools.append({"check": None, "label": "Known malware", "tool": "ClamAV", "found": virus.reason is None,
                      "version": virus.version, "reason": virus.reason})
        return {"version": __version__, "tools": tools, "categories": CATEGORIES, "severities": SEVERITIES}


def describe(db: Database, scan: int) -> dict | None:
    """Everything the page shows above the list of problems."""
    row = db.scan(scan)
    if row is None:
        return None
    target = Target(row["owner"], row["name"])
    checks = [{**{k: c[k] for k in c.keys() if k not in ("scan_id", "position", "notes")},
               "notes": json.loads(c["notes"] or "[]")} for c in db.checks(scan)]
    severities = json.loads(row["severities"] or "{}")
    safety = json.loads(row["safety"] or "null")
    verdict = None
    if row["state"] == "completed":
        verdict = summary.verdict([(Status(c["status"]), c["finding_count"] or 0) for c in checks], severities, safety)
        if safety is None:
            verdict += " This report is from before the safety check existed. Scan again to add it."
    return {
        "id": row["id"],
        "repository": {"id": row["repository_id"], "owner": row["owner"], "name": row["name"],
                       "url": github_url.clone_url(target).removesuffix(".git")},
        "state": row["state"], "stage": row["stage"], "cancel_requested": bool(row["cancel_requested"]),
        "requested_ref": row["requested_ref"], "branch": row["branch"], "commit": row["commit_sha"],
        "created_at": row["created_at"], "started_at": row["started_at"], "finished_at": row["finished_at"],
        "error": {"code": row["error_code"], "message": row["error_message"]} if row["error_code"] else None,
        "comparable": None if row["comparable"] is None else bool(row["comparable"]),
        "source_deleted": bool(row["source_deleted"]),
        "metadata": json.loads(row["metadata"] or "null"), "inventory": json.loads(row["inventory"] or "null"),
        "checks": checks, "severities": severities, "safety": safety, "score": json.loads(row["score"] or "null"),
        "verdict": verdict, "fixable": row["state"] == "completed" and db.fixable(scan),
        "app_version": row["app_version"], "ruleset_version": row["ruleset_version"],
    }


def _totals(db: Database, scan) -> dict:
    return {"stored_total": db.stored(scan["id"]),
            "detected_total": sum(json.loads(scan["severities"] or "{}").values())}


def _step(s: dict) -> dict:
    severity, details = SEVERITIES[s["worst"]], [d for d, _ in s["osv"]]
    return {
        "key": s["step"], "check": s["check_key"], "rule_id": s["rule_id"], "title": s["title"], "severity": severity,
        "counts": {name: s[f"n{i}"] for i, name in enumerate(SEVERITIES) if s[f"n{i}"]}, "count": s["count"],
        "files": s["files"], "path": s["path"] if s["files"] == 1 else None,
        "package": details[0]["package"] if details else None, "versions": sorted({d["version"] for d in details}),
        "fixed": osv.common_fix(details) if details else None,
        "remediation": osv.common_remedy(details, {r for _, r in s["osv"]}) if details else s["remediation"],
        "why": rules.why(s["rule_id"], severity), "fixable": bool(s["fixable"]),
    }


def _finding(f, scan) -> dict:
    link, details = None, json.loads(f["details"])
    if f["path"] and f["link_ok"]:
        old = f["check_key"] == "history"  # the current version may not have this file
        link = github_url.blob_url(Target(scan["owner"], scan["name"]), details["commit"] if old else scan["commit_sha"],
                                   f["path"], details["line"] if old else f["start_line"], None if old else f["end_line"])
    hidden = ("scan_id", "severity_rank", "link_ok", "excerpt", "details", "detections")
    return {**{k: f[k] for k in f.keys() if k not in hidden}, "github_url": link,
            "why": rules.why(f["rule_id"], f["severity"]),
            "excerpt": json.loads(f["excerpt"] or "null"), "details": details,
            "detections": json.loads(f["detections"])}
