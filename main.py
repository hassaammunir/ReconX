"""ReconX entry point.

GUI:        python main.py
Headless:   python main.py scan --project Acme --targets example.com,app.example.com --mode passive
            python main.py scan --project Acme --targets-file scope.txt --mode hybrid --authorized
            python main.py report --assessment 3 --format pdf
            python main.py monitor                      (runs due scheduled reassessments forever)
            python main.py list
"""
from __future__ import annotations

import argparse
import sys

from app.core.configuration import ROOT_DIR, get_config
from app.core.logging_setup import setup_logging
from app.database.db import get_db


def run_gui() -> int:
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication

    from app.ui.main_window import MainWindow
    from app.ui.theme import QSS

    app = QApplication(sys.argv)
    app.setApplicationName("ReconX")
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    app.setStyleSheet(QSS)
    from app.ui.workers import wait_all

    win = MainWindow(get_db())
    win.show()
    app.aboutToQuit.connect(wait_all)
    return app.exec()


def cli(argv: list[str]) -> int:
    from app.core.models import classify_target

    p = argparse.ArgumentParser(prog="reconx", description="ReconX headless mode")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="run an assessment")
    s.add_argument("--project", required=True)
    s.add_argument("--targets", default="", help="comma-separated targets")
    s.add_argument("--targets-file")
    s.add_argument("--mode", choices=["passive", "active", "hybrid"], default="passive")
    s.add_argument("--authorized", action="store_true", help="confirm you are authorised to actively test all targets")
    s.add_argument("--modules", default="", help="comma-separated module names (default: all default modules)")
    s.add_argument("--ports", default="", help="port profile: top100|web|top1000|full or a custom list like 22,80,8000-8100")
    s.add_argument("--report", choices=["html", "pdf", "json", "csv"], help="write a report when finished")
    r = sub.add_parser("report", help="generate a report")
    r.add_argument("--assessment", type=int, required=True)
    r.add_argument("--format", choices=["html", "pdf", "json", "csv"], default="html")
    sub.add_parser("monitor", help="run scheduled reassessments (headless)")
    sub.add_parser("list", help="list projects and assessments")
    args = p.parse_args(argv)
    db = get_db()

    if args.cmd == "scan":
        from app.core.orchestrator import Orchestrator
        raw = [t for t in args.targets.split(",") if t.strip()]
        if args.targets_file:
            raw += open(args.targets_file, encoding="utf-8").read().splitlines()
        targets = [c for c in (classify_target(t) for t in raw) if c]
        if not targets:
            print("No valid targets.", file=sys.stderr)
            return 2
        if args.mode != "passive" and not args.authorized:
            print("Active/hybrid mode requires --authorized (you must have permission to test every target).", file=sys.stderr)
            return 2
        pid = db.create_project(args.project)
        for ttype, value in targets:
            db.add_target(pid, value, ttype.value, args.authorized)
        overrides = {}
        if args.ports:
            if args.ports in ("top100", "web", "top1000", "full"):
                overrides["scan.port_profile"] = args.ports
            else:
                overrides.update({"scan.port_profile": "custom", "scan.custom_ports": args.ports})

        def emit(e):
            if e["type"] == "finding":
                print(f"  [{e['severity'].upper():8}] {e['title']}  —  {e['asset']}")
            elif e["type"] == "module" and e["status"] in ("completed", "skipped", "failed"):
                print(f"[{e['status']:>9}] {e['module']} {e.get('message', '')}")
        aid = Orchestrator(db).run_sync(project_id=pid, name=f"CLI {args.mode} assessment", mode=args.mode,
                                        modules=[m for m in args.modules.split(",") if m] or None, emit=emit,
                                        overrides=overrides)
        a = db.get_assessment(aid)
        print(f"\nAssessment #{aid}: {a['status']} · risk {a['risk_rating']} ({a['risk_score']}/100)")
        if args.report:
            args.assessment, args.format = aid, args.report
            args.cmd = "report"
    if args.cmd == "report":
        from app.reporting import report_generator as rg
        fn = {"html": rg.export_html, "pdf": rg.export_pdf, "json": rg.export_json, "csv": rg.export_csv}[args.format]
        print(f"Report: {fn(db, args.assessment)}")
    elif args.cmd == "monitor":
        from app.core.scheduler import run_headless_monitor
        run_headless_monitor(db, int(get_config().get("monitoring.check_interval_sec", 60)))
    elif args.cmd == "list":
        for a in db.list_assessments(limit=100):
            print(f"#{a['id']:<4} {a['project_name']:<22} {a['mode']:<8} {a['status']:<10} {a['risk_rating'] or '-':<9} "
                  f"{a['vuln_count']:>4} findings  {a['started_at']}")
    return 0


def main() -> int:
    cfg = get_config()
    setup_logging(ROOT_DIR / "data" / "logs", cfg.get("general.log_level", "INFO"))
    if len(sys.argv) > 1:
        return cli(sys.argv[1:])
    return run_gui()


if __name__ == "__main__":
    sys.exit(main())
