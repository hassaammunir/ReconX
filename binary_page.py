"""Binary Analysis page: static PE/ELF analysis, disassembly, Ghidra decompilation, YARA, comparison."""
from __future__ import annotations

import html
import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit, QPushButton, QSplitter,
                               QTabWidget, QVBoxLayout, QWidget)

from app.integrations.ghidra import ghidra_available, run_ghidra
from app.reverse_engineering.binary.binary_analyzer import analyse_binary, binary_findings, compare_binaries
from app.ui import theme
from app.ui.widgets import BasePage, DataTable, DetailView
from app.ui.workers import run_task


def _mono() -> QPlainTextEdit:
    t = QPlainTextEdit()
    t.setReadOnly(True)
    t.setLineWrapMode(QPlainTextEdit.NoWrap)
    t.setStyleSheet("font-family: Consolas, 'DejaVu Sans Mono', monospace; font-size: 9pt;")
    return t


class BinaryPage(BasePage):
    title = "Binary Analysis"
    subtitle = ("Reverse engineering of authorised Windows PE and Linux ELF files: metadata, hardening, imports, strings, "
                "functions, disassembly, Ghidra decompilation, YARA and binary diffing.")

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.result: dict | None = None
        self.add_action("Open binary…", self.open_file, primary=True)
        self.ghidra_btn = self.add_action("Decompile with Ghidra", self.run_ghidra)
        self.compare_btn = self.add_action("Compare with…", self.compare)
        self.link_btn = self.add_action("Add findings to current assessment", self.link)
        for b in (self.ghidra_btn, self.compare_btn, self.link_btn):
            b.setEnabled(False)
        self.status = QLabel("Open a file to begin. History of analysed binaries is listed below.")
        self.status.setObjectName("Muted")
        self.body.addWidget(self.status)
        tabs = QTabWidget()
        self.overview = DetailView()
        self.sections = DataTable([("name", "Section"), ("vaddr", "VA"), ("vsize", "Virtual size"), ("rawsize", "Raw size"),
                                   ("entropy", "Entropy"), ("flags", "Flags")])
        self.imports = DataTable([("severity", "Risk"), ("library", "Library"), ("name", "Function"), ("category", "Category"),
                                  ("address", "Address")])
        self.exports = DataTable([("name", "Export"), ("address", "Address")])
        self.strings = DataTable([("offset", "Offset"), ("enc", "Enc"), ("value", "String")])
        self.interesting = DataTable([("kind", "Class"), ("value", "Value")])
        self.functions = DataTable([("name", "Function"), ("address", "Address"), ("size", "Size")])
        self.disasm = _mono()
        gh = QSplitter(Qt.Horizontal)
        self.gh_funcs = DataTable([("name", "Function"), ("entry", "Entry"), ("size", "Size"), ("dangerous", "Calls dangerous"),
                                   ("decompiled", "Decompiled")])
        self.gh_funcs.row_selected.connect(self._show_decomp)
        self.gh_code = _mono()
        gh.addWidget(self.gh_funcs)
        gh.addWidget(self.gh_code)
        gh.setSizes([500, 700])
        self.yara = DataTable([("rule", "Rule"), ("tags", "Tags"), ("meta", "Meta")])
        self.diff = DetailView()
        self.history = DataTable([("id", "#"), ("created_at", "Analysed"), ("path", "File"), ("format", "Format"),
                                  ("arch", "Arch"), ("risk_score", "Risk"), ("sha256", "SHA-256")])
        self.history.row_activated.connect(self._load_history)
        for w, name in ((self.overview, "Overview"), (self.sections, "Sections"), (self.imports, "Imports"),
                        (self.exports, "Exports"), (self.interesting, "Interesting strings"), (self.strings, "All strings"),
                        (self.functions, "Functions"), (self.disasm, "Disassembly (entry)"), (gh, "Ghidra decompiler"),
                        (self.yara, "YARA"), (self.diff, "Binary diff"), (self.history, "History")):
            tabs.addTab(w, name)
        self.tabs = tabs
        self.body.addWidget(tabs, 1)

    def refresh(self):
        self.history.set_rows(self.db.query("SELECT id, created_at, path, format, arch, risk_score, sha256 FROM binary_analyses "
                                            "ORDER BY id DESC LIMIT 200"))
        self.ghidra_btn.setToolTip("" if ghidra_available() else "Configure the analyzeHeadless path in Settings")

    # ------------------------------------------------------------- actions
    def open_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open authorised binary", "", "Executables (*.exe *.dll *.sys *.so *.elf *.bin *);;All (*)")
        if not path:
            return
        self.status.setText(f"Analysing {path}…")
        run_task(analyse_binary, path, on_result=self._loaded, on_error=self._err)

    def _err(self, e: str):
        self.status.setText(e)
        QMessageBox.critical(self, "ReconX", e)

    def _loaded(self, r: dict):
        self.result = r
        self.db.execute("""INSERT INTO binary_analyses(project_id, path, sha256, format, arch, risk_score, result_json)
                           VALUES(?,?,?,?,?,?,?)""", (self.state.project_id, r["path"], r["sha256"], r.get("format", ""),
                                                      r.get("arch", ""), r.get("risk_score", 0), json.dumps(r, default=str)))
        self._render(r)
        self.refresh()

    def _load_history(self, row: dict):
        rec = self.db.one("SELECT result_json FROM binary_analyses WHERE id=?", (row["id"],))
        if rec:
            self.result = json.loads(rec["result_json"])
            self._render(self.result)
            self.tabs.setCurrentIndex(0)

    def _render(self, r: dict):
        for b in (self.ghidra_btn, self.compare_btn, self.link_btn):
            b.setEnabled(True)
        self.status.setText(f"{r['name']} · {r.get('format')} {r.get('arch')} · risk {r.get('risk_score')}/10 · "
                            f"{len(r.get('imports', []))} imports · {len(r.get('functions', []))} functions · {r['string_count']} strings")
        mit = "".join(f"<tr><td class='k'>{html.escape(k)}</td><td style='color:{theme.ACCENT if v else theme.DANGER}'>"
                      f"{'✔ ' + str(v) if v not in (False, None) else ('✘ missing' if v is False else 'n/a')}</td></tr>"
                      for k, v in (r.get("mitigations") or {}).items())
        rf = "".join(f"<div>{html.escape(f)}</div>" for f in r.get("risk_factors", []))
        vi = "".join(f"<tr><td class='k'>{html.escape(k)}</td><td>{html.escape(str(v))}</td></tr>" for k, v in (r.get("version_info") or {}).items())
        errs = "".join(f"<div style='color:{theme.DANGER}'>{html.escape(e)}</div>" for e in r.get("errors", []))
        self.overview.show_kv(r["name"], [
            ("Path", r["path"]), ("Size", f"{r['size']:,} bytes"), ("Format", r.get("format")), ("Architecture", r.get("arch")),
            ("Type", r.get("type", "")), ("Subsystem / ABI", r.get("subsystem", "")), ("Compile time", r.get("compile_time", "")),
            ("Entry point", r.get("entry_point", "")), ("Image base", r.get("image_base", "")), ("MD5", r["md5"]),
            ("SHA-1", r["sha1"]), ("SHA-256", r["sha256"]), ("Imphash", r.get("imphash", "")), ("PDB path", r.get("pdb", "")),
            ("Overall entropy", r["entropy"]), ("Packers", ", ".join(r.get("packers", [])) or "none detected"),
            ("Risk score", f"{r.get('risk_score')}/10")],
            f"{errs}<h3>Security mitigations</h3><table>{mit}</table><h3>Risk factors</h3>{rf or '<p class=muted>none</p>'}"
            f"<h3>Version information</h3><table>{vi}</table>")
        self.sections.set_rows(r.get("sections", []))
        susp = {}
        from app.reverse_engineering.binary.binary_analyzer import SUSPICIOUS_APIS, UNSAFE_C_FUNCS
        for cat, apis in r.get("suspicious_apis", {}).items():
            for a in apis:
                susp[a] = (SUSPICIOUS_APIS[cat][0], cat)
        imps = []
        for i in r.get("imports", []):
            sev, cat = susp.get(i["name"], ("", ""))
            if not sev and i["name"] in UNSAFE_C_FUNCS:
                sev, cat = "low", f"Unsafe C function ({UNSAFE_C_FUNCS[i['name']]})"
            imps.append({**i, "severity": sev, "category": cat})
        imps.sort(key=lambda x: ["high", "medium", "low", "info", ""].index(x["severity"]))
        self.imports.set_rows(imps)
        self.exports.set_rows(r.get("exports", []))
        self.strings.set_rows(r.get("strings", []))
        self.interesting.set_rows([{"kind": k, "value": v} for k, vals in r.get("interesting_strings", {}).items() for v in vals])
        self.functions.set_rows(r.get("functions", []))
        self.disasm.setPlainText("\n".join(f"{d['address']:>14}  {d['bytes']:<24} {d['mnemonic']:<8} {d['op']}"
                                           for d in r.get("disassembly", [])) or "Disassembly unavailable for this architecture.")
        self.yara.set_rows([{"rule": y["rule"], "tags": ", ".join(y.get("tags", [])), "meta": json.dumps(y.get("meta", {}))}
                            for y in r.get("yara", [])])
        gh = r.get("ghidra")
        if gh:
            self._render_ghidra(gh)

    def run_ghidra(self):
        if not self.result:
            return
        if not ghidra_available():
            QMessageBox.information(self, "ReconX", "Ghidra is not configured.\nOn Kali: sudo apt install ghidra, then set "
                                                    "Settings → Tools → Ghidra analyzeHeadless to /usr/share/ghidra/support/analyzeHeadless")
            return
        self.status.setText("Ghidra headless analysis running (this can take several minutes)…")
        self.ghidra_btn.setEnabled(False)
        run_task(run_ghidra, self.result["path"], on_result=self._ghidra_done, on_error=self._err)

    def _ghidra_done(self, gh: dict):
        self.ghidra_btn.setEnabled(True)
        if gh.get("error"):
            self._err(gh["error"])
            return
        self.result["ghidra"] = gh
        self.db.execute("UPDATE binary_analyses SET result_json=? WHERE sha256=? AND id=(SELECT MAX(id) FROM binary_analyses WHERE sha256=?)",
                        (json.dumps(self.result, default=str), self.result["sha256"], self.result["sha256"]))
        self._render_ghidra(gh)
        self.status.setText(f"Ghidra: {gh['function_count']} functions, {len(gh['decompiled'])} decompiled ({gh['language']})")
        self.tabs.setCurrentWidget(self.gh_funcs.parentWidget())

    def _render_ghidra(self, gh: dict):
        self._decomp = gh.get("decompiled", {})
        self.gh_funcs.set_rows([{**f, "dangerous": ", ".join(f.get("calls_dangerous", [])),
                                 "decompiled": "yes" if f["entry"] in self._decomp else ""}
                                for f in gh.get("functions", []) if not f.get("external")])

    def _show_decomp(self, f: dict):
        self.gh_code.setPlainText(getattr(self, "_decomp", {}).get(f.get("entry"), "// not decompiled (outside the top-N "
                                                                                    "functions selected for decompilation)"))

    def compare(self):
        if not self.result:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Second binary to compare", "", "All (*)")
        if path:
            self.status.setText("Analysing second binary for comparison…")
            run_task(lambda p: compare_binaries(self.result, analyse_binary(p, run_yara=False)), path,
                     on_result=self._diff_done, on_error=self._err)

    def _diff_done(self, d: dict):
        def lst(items):
            return "".join(f"<div>{html.escape(str(i))}</div>" for i in items[:150]) or "<p class='muted'>none</p>"
        caps = ["%s: %s" % (k, v) for k, v in d["suspicious_added"].items()]
        secs = ["%s: %s" % (s["name"], s["change"]) for s in d["sections_changed"]]
        mits = ["%s: %s → %s" % (k, a, b) for k, (a, b) in d["mitigations_changed"].items()]
        self.diff.setHtml(
            f"<h2>Binary comparison</h2><p>Identical: <b>{d['identical']}</b> · string similarity {d['string_similarity']:.1%} · "
            f"functions {d['function_count'][0]} → {d['function_count'][1]} · risk {d['risk_score'][0]} → {d['risk_score'][1]}</p>"
            f"<h3>New suspicious capabilities</h3>{lst(caps)}"
            f"<h3>Imports added</h3>{lst(d['imports_added'])}<h3>Imports removed</h3>{lst(d['imports_removed'])}"
            f"<h3>Sections changed</h3>{lst(secs)}<h3>Mitigations changed</h3>{lst(mits)}"
            f"<h3>Strings added</h3>{lst(d['strings_added'])}<h3>Strings removed</h3>{lst(d['strings_removed'])}")
        self.tabs.setCurrentWidget(self.diff)
        self.status.setText("Comparison complete")

    def link(self):
        aid = self.state.assessment_id
        if not (self.result and aid):
            QMessageBox.information(self, "ReconX", "Select an assessment in the top bar first.")
            return
        fs = binary_findings(self.result)
        for f in fs:
            self.db.save_finding(aid, f)
        from app.vulnerability.correlation.correlator import correlate
        correlate(self.db, aid)
        self.state.data_changed.emit()
        QMessageBox.information(self, "ReconX", f"{len(fs)} binary finding(s) added to assessment #{aid} and re-correlated.")
