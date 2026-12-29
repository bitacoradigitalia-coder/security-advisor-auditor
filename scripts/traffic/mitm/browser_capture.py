"""Captura de sesiones de navegador via proxy MITM (Playwright opcional).

Lanza Chromium con el proxy MITM local y ``ignore_https_errors``, navega a la
URL y deja los exchanges registrados en ``TrafficStore`` ligado a la tarea.
Sigue el patron opcional de ``dom_verify``: sin Playwright retorna error
controlado, sin romper nada y sin dependencias nuevas obligatorias.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Optional

from scripts.engine.tools import ToolResult
from scripts.graph.backend import connect_database
from scripts.traffic.store import TrafficStore

from .proxy import MitmProxy

PLAYWRIGHT_AVAILABLE = importlib.util.find_spec("playwright") is not None


def capture_session(
    url: str,
    db_path: str,
    ca_dir: Path,
    task_id: Optional[str] = None,
    headless: bool = True,
) -> ToolResult:
    if not url.startswith(("http://", "https://")):
        return ToolResult(ok=False, tool="browser_capture", target=url, error="URL invalida")
    if not PLAYWRIGHT_AVAILABLE:
        return ToolResult(ok=False, tool="browser_capture", target=url, error="playwright no instalado (opcional)")
    from playwright.sync_api import sync_playwright

    proxy = MitmProxy(db_path, ca_dir, port=0, task_id=task_id)
    proxy.start()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=headless,
                proxy={"server": f"http://127.0.0.1:{proxy.actual_port}"},
            )
            try:
                context = browser.new_context(ignore_https_errors=True)
                page = context.new_page()
                page.goto(url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_timeout(1000)
                context.close()
            finally:
                browser.close()
    except Exception as exc:
        return ToolResult(ok=False, tool="browser_capture", target=url, error=f"{type(exc).__name__}: {exc}")
    finally:
        proxy.stop()
    with connect_database(db_path) as db:
        exchanges = TrafficStore(db).list(task_id=task_id)
    return ToolResult(
        ok=True,
        tool="browser_capture",
        target=url,
        facts=[{"kind": "browser_session_captured", "url": url, "exchanges": len(exchanges)}],
    )
