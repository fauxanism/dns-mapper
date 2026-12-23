"""DNS Mapper web application."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import threading
import time
from collections import OrderedDict, defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_file, url_for

from modules.analyzer import DomainAnalyzer, Options, parse_resolver
from modules.config import Settings
from modules.dns_records import ALL_TYPES, QUERYABLE_TYPES
from modules.graph_generator import FORMATS, INSTALL_HELP, MODES, GraphvizUnavailable, engine, render
from modules.result_model import AnalysisResult

BASE = Path(__file__).resolve().parent
RESULT_ID = re.compile(r"[0-9a-f]{32}")
log = logging.getLogger("dnsmapper")


class ResultStore:
    """Recent results in memory, with exported files on disk.

    File paths are built only from a server-generated id and values from fixed lists,
    never from user input, which rules out path traversal.
    """

    def __init__(self, diagrams: Path, exports: Path, capacity: int = 40) -> None:
        self.diagrams, self.exports, self.capacity = diagrams, exports, capacity
        self._items: OrderedDict[str, AnalysisResult] = OrderedDict()
        self._lock = threading.Lock()
        self._render_locks: defaultdict[str, threading.Lock] = defaultdict(threading.Lock)
        for folder in (diagrams, exports):
            folder.mkdir(parents=True, exist_ok=True)

    def add(self, result: AnalysisResult) -> None:
        self.json_path(result.id).write_text(
            json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        with self._lock:
            self._items[result.id] = result
            expired = [self._items.popitem(last=False)[0] for _ in range(len(self._items) - self.capacity)]
        for old in expired:
            self._remove_files(old)

    def get(self, result_id: str) -> AnalysisResult | None:
        with self._lock:
            return self._items.get(result_id)

    def json_path(self, result_id: str) -> Path:
        return self.exports / f"{result_id}.json"

    def diagram(self, result: AnalysisResult, mode: str, fmt: str, timeout: float) -> Path:
        """Path of a rendered diagram, rendering it on first use."""
        path = self.diagrams / result.id / f"{mode}.{fmt}"
        with self._render_locks[result.id]:
            if not path.exists():
                data = render(result, mode, fmt, timeout)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        return path

    def _remove_files(self, result_id: str) -> None:
        self.json_path(result_id).unlink(missing_ok=True)
        shutil.rmtree(self.diagrams / result_id, ignore_errors=True)
        self._render_locks.pop(result_id, None)

    def purge_older_than(self, seconds: float) -> None:
        """Delete files left by earlier runs. Only names this application generates are touched."""
        limit = time.time() - seconds
        for path in list(self.exports.glob("*.json")) + list(self.diagrams.iterdir()):
            if RESULT_ID.fullmatch(path.stem) and path.stat().st_mtime < limit:
                self._remove_files(path.stem)


class RateLimiter:
    """Sliding one-minute window per client address."""

    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._hits: defaultdict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[client]
            while hits and now - hits[0] > 60:
                hits.popleft()
            if len(hits) >= self.per_minute:
                return False
            hits.append(now)
            return True


def create_app(settings: Settings | None = None, analyzer: DomainAnalyzer | None = None,
               data_dir: Path | None = None) -> Flask:
    """Application factory. ``analyzer`` and ``data_dir`` are injectable for tests."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    settings = settings or Settings.from_env()
    analyzer = analyzer or DomainAnalyzer(settings)
    store = ResultStore((data_dir or BASE / "static") / "generated", (data_dir or BASE) / "exports")
    store.purge_older_than(24 * 3600)
    limiter = RateLimiter(int(os.environ.get("ANALYSES_PER_MINUTE", "20") or 20))
    slots = threading.BoundedSemaphore(3)

    def page(status: int = 200, **context):
        defaults = {"result": None, "error": "", "form": {}, "query_types": QUERYABLE_TYPES,
                    "record_order": ALL_TYPES, "engine": engine(), "install_help": INSTALL_HELP}
        return render_template("index.html", **{**defaults, **context}), status

    def run(form) -> AnalysisResult:
        """Validate request options and analyse. Raises ``ValueError`` for bad options."""
        qtype = str(form.get("type") or "A").upper()
        if qtype not in QUERYABLE_TYPES:
            raise ValueError("Unsupported record type.")
        try:
            resolver = parse_resolver(str(form.get("resolver") or ""))
        except ValueError:
            raise ValueError("The resolver must be an IPv4 or IPv6 address, for example 1.1.1.1.") from None

        def enabled(name: str) -> bool:
            return str(form.get(name) or "").lower() in {"1", "on", "true", "yes"}
        options = Options(qtype, resolver, enabled("intel"), enabled("subdomains"))
        result = analyzer.analyze(str(form.get("domain") or ""), options)
        store.add(result)
        return result

    def admit() -> tuple[str, int] | None:
        """Reason to refuse an analysis, if any."""
        origin = request.headers.get("Origin")
        if origin and urlsplit(origin).netloc != request.host:
            return "Cross-site requests are not accepted.", 403
        if not limiter.allow(request.remote_addr or "?"):
            return "Too many analyses. Wait a minute and try again.", 429
        return None

    def find(result_id: str) -> AnalysisResult:
        result = store.get(result_id) if RESULT_ID.fullmatch(result_id) else None
        if result is None:
            abort(404)
        return result

    @app.get("/")
    def index():
        return page()

    @app.post("/analyze")
    def analyze():
        refused = admit()
        if refused:
            return page(refused[1], error=refused[0], form=request.form)
        with slots:
            try:
                result = run(request.form)
            except ValueError as exc:
                return page(400, error=str(exc), form=request.form)
        return redirect(url_for("results", result_id=result.id), code=303)

    @app.get("/results/<result_id>")
    def results(result_id: str):
        result = find(result_id)
        return page(result=result, form={"domain": result.validation.raw_input, "type": result.query_type})

    @app.get("/diagram/<result_id>/<mode>.<fmt>")
    def diagram(result_id: str, mode: str, fmt: str):
        if mode not in MODES or fmt not in FORMATS:
            abort(404)
        result = find(result_id)
        try:
            path = store.diagram(result, mode, fmt, settings.render_timeout)
        except GraphvizUnavailable as exc:
            return Response(str(exc), 503, mimetype="text/plain")
        except RuntimeError as exc:
            log.error("Rendering failed: %s", exc)
            return Response("The diagram could not be rendered.", 500, mimetype="text/plain")
        return send_file(path, mimetype=FORMATS[fmt], as_attachment="download" in request.args,
                         download_name=f"{safe_name(result)}-{mode}.{fmt}")

    @app.get("/export/<result_id>.json")
    def export_json(result_id: str):
        result = find(result_id)
        return send_file(store.json_path(result.id), mimetype="application/json", as_attachment=True,
                         download_name=f"{safe_name(result)}-dns-report.json")

    @app.post("/api/analyze")
    def api_analyze():
        refused = admit()
        if refused:
            return jsonify(error=refused[0]), refused[1]
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="Send a JSON object with a 'domain' field."), 400
        with slots:
            try:
                return jsonify(run(body).to_dict())
            except ValueError as exc:
                return jsonify(error=str(exc)), 400

    @app.errorhandler(404)
    def not_found(_):
        return page(404, error="That result does not exist or has expired. Run the analysis again.")

    @app.after_request
    def secure(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    @app.template_filter("clock")
    def clock(value: str) -> str:
        """Time part of an ISO timestamp (UTC)."""
        return value[11:23] if len(value) > 22 else value

    @app.template_filter("tone")
    def tone(status: str) -> str:
        """CSS class for a status."""
        text = str(status)
        if text in {"SUCCESS", "success", "ok", "succeeded", "secure"}:
            return "good"
        if text in {"NODATA", "warning", "not_established", "indeterminate", "insecure"}:
            return "warn"
        if text in {"NOT_ATTEMPTED", "not_attempted", "not_applicable", ""}:
            return "idle"
        return "bad"

    return app


def safe_name(result: AnalysisResult) -> str:
    """File name stem containing only harmless characters."""
    return re.sub(r"[^a-z0-9.-]+", "_", (result.domain or "invalid-input").lower())[:80].strip(".") or "result"


if __name__ == "__main__":
    load_dotenv(BASE / ".env")
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not engine():
        log.warning(INSTALL_HELP)
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5050"))
    log.info("DNS Mapper is running at http://%s:%d (Graphviz engine: %s)", host, port, engine() or "none")
    create_app().run(host=host, port=port, threaded=True, debug=False)
