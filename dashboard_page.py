"""Dashboard: live statistics from the database (latest completed assessment of each project)."""
from __future__ import annotations

from PySide6.QtWidgets import QGridLayout, QHBoxLayout

from app.ui import theme
from app.ui.widgets import BarChart, BasePage, Card, DataTable, DonutChart, StatCard


class DashboardPage(BasePage):
    title = "Security Dashboard"
    subtitle = "Attack surface and risk posture across the latest assessment of each project (or the selected project)."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.add_action("Refresh", self.refresh)
        grid = QGridLayout()
        grid.setSpacing(10)
        self.cards = {}
        spec = [("assets", "Total assessed assets", theme.ACCENT), ("domains", "Domains", theme.ACCENT_2),
                ("subdomains", "Subdomains", theme.ACCENT_2), ("ips", "IP addresses", "#b37feb"),
                ("services", "Exposed services", "#ffc53d"), ("vulns", "Total findings", theme.TEXT),
                ("critical", "Critical", theme.SEVERITY_COLORS["critical"]), ("high", "High", theme.SEVERITY_COLORS["high"]),
                ("medium", "Medium", theme.SEVERITY_COLORS["medium"]), ("low", "Low", theme.SEVERITY_COLORS["low"])]
        for i, (key, label, color) in enumerate(spec):
            c = StatCard(label, color)
            self.cards[key] = c
            grid.addWidget(c, i // 5, i % 5)
        self.body.addLayout(grid)

        charts = QHBoxLayout()
        c1 = Card("Vulnerability distribution")
        self.donut = DonutChart()
        c1.lay.addWidget(self.donut)
        c2 = Card("Most exposed services")
        self.services_chart = BarChart(theme.ACCENT_2)
        c2.lay.addWidget(self.services_chart)
        c3 = Card("Findings by category")
        self.cat_chart = BarChart("#ff7a45")
        c3.lay.addWidget(self.cat_chart)
        for c in (c1, c2, c3):
            charts.addWidget(c, 1)
        self.body.addLayout(charts)

        tables = QHBoxLayout()
        c4 = Card("Latest assessments")
        self.latest = DataTable([("id", "#"), ("project_name", "Project"), ("mode", "Mode"), ("status", "Status"),
                                 ("risk_rating", "Risk"), ("risk_score", "Score"), ("vuln_count", "Findings"),
                                 ("started_at", "Started")], searchable=False)
        self.latest.row_activated.connect(lambda r: self.state.set_assessment(r.get("id")))
        c4.lay.addWidget(self.latest)
        c5 = Card("Recent security changes")
        self.changes = DataTable([("created_at", "When"), ("project_name", "Project"), ("event_type", "Change"),
                                  ("asset", "Asset"), ("details", "Details"), ("severity", "Severity")], searchable=False)
        c5.lay.addWidget(self.changes)
        tables.addWidget(c4, 1)
        tables.addWidget(c5, 1)
        self.body.addLayout(tables, 1)
        state.project_changed.connect(lambda _: self.isVisible() and self.refresh())

    def refresh(self):
        pid = self.state.project_id
        st = self.db.stats(pid)
        for k, card in self.cards.items():
            card.set(st.get(k, 0))
        self.donut.set_data([(s.capitalize(), st.get(s, 0), theme.SEVERITY_COLORS[s])
                             for s in ("critical", "high", "medium", "low", "info")], str(st.get("vulns", 0)))
        ids = st.get("latest_ids", [])
        if ids:
            marks = ",".join("?" * len(ids))
            svc = self.db.query(f"""SELECT COALESCE(NULLIF(service,''),'port ' || port) AS s, COUNT(*) n FROM services
                                    WHERE assessment_id IN ({marks}) GROUP BY s ORDER BY n DESC LIMIT 10""", ids)
            self.services_chart.set_data([(r["s"], r["n"]) for r in svc])
            cats = self.db.query(f"""SELECT COALESCE(NULLIF(category,''),'other') AS c, COUNT(*) n FROM vulnerabilities
                                     WHERE assessment_id IN ({marks}) AND status!='duplicate' AND severity!='info'
                                     GROUP BY c ORDER BY n DESC LIMIT 10""", ids)
            self.cat_chart.set_data([(r["c"], r["n"]) for r in cats])
        else:
            self.services_chart.set_data([])
            self.cat_chart.set_data([])
        self.latest.set_rows(self.db.list_assessments(pid, limit=25))
        self.changes.set_rows(self.db.list_events(pid, limit=100))
