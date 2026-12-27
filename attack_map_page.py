"""Attack Surface Intelligence map: interactive graph of domains → hosts → IPs → services → technologies."""
from __future__ import annotations

import html
import math

import networkx as nx
from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (QCheckBox, QGraphicsEllipseItem, QGraphicsItem, QGraphicsLineItem, QGraphicsScene,
                               QGraphicsSimpleTextItem, QGraphicsView, QHBoxLayout, QLabel, QSplitter)

from app.ui import theme
from app.ui.widgets import BasePage, DetailView
from app.vulnerability.correlation.correlator import graph_for_ui

MAX_NODES = 600


class Edge(QGraphicsLineItem):
    def __init__(self, a: "Node", b: "Node", rel: str):
        super().__init__()
        self.a, self.b = a, b
        self.setPen(QPen(QColor(theme.BORDER), 1.2))
        self.setZValue(-1)
        self.setToolTip(rel)
        a.edges.append(self)
        b.edges.append(self)
        self.adjust()

    def adjust(self):
        self.setLine(self.a.pos().x(), self.a.pos().y(), self.b.pos().x(), self.b.pos().y())


class Node(QGraphicsEllipseItem):
    def __init__(self, data: dict, page: "AttackSurfacePage"):
        r = 7 + min(10, data["findings"] * 1.5) + data["risk"]
        super().__init__(-r, -r, 2 * r, 2 * r)
        self.data_ = data
        self.page = page
        self.edges: list[Edge] = []
        color = QColor(theme.NODE_COLORS.get(data["type"], "#888"))
        self.setBrush(QBrush(color))
        ring = theme.SEVERITY_COLORS["critical"] if data["risk"] >= 7 else theme.SEVERITY_COLORS["high"] if data["risk"] >= 4 \
            else "#0b1018"
        self.setPen(QPen(QColor(ring), 3 if data["risk"] >= 4 else 1))
        self.setFlags(QGraphicsItem.ItemIsMovable | QGraphicsItem.ItemIsSelectable | QGraphicsItem.ItemSendsGeometryChanges)
        self.setToolTip(f"{data['type']}: {data['label']}\nrisk {data['risk']}  findings {data['findings']}")
        self.setCursor(Qt.PointingHandCursor)
        label = data["label"] if len(data["label"]) < 34 else data["label"][:31] + "…"
        self.text = QGraphicsSimpleTextItem(label, self)
        self.text.setBrush(QColor(theme.TEXT))
        f = QFont()
        f.setPointSize(7)
        self.text.setFont(f)
        self.text.setPos(r + 3, -6)

    def itemChange(self, change, value):
        if change == QGraphicsItem.ItemPositionHasChanged:
            for e in self.edges:
                e.adjust()
        return super().itemChange(change, value)

    def mousePressEvent(self, e):
        self.page.show_node(self.data_)
        super().mousePressEvent(e)


class GraphView(QGraphicsView):
    def __init__(self, scene):
        super().__init__(scene)
        self.setRenderHint(QPainter.Antialiasing)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setBackgroundBrush(QColor("#090d14"))

    def wheelEvent(self, e):
        factor = 1.15 if e.angleDelta().y() > 0 else 1 / 1.15
        self.scale(factor, factor)


class AttackSurfacePage(BasePage):
    title = "Attack Surface Map"
    subtitle = "Correlated relationships between domains, hosts, IPs, services, technologies and scripts. Node size = findings, ring = risk."

    def __init__(self, state, parent=None):
        super().__init__(state, parent)
        self.add_action("Fit", self.fit)
        self.add_action("Re-layout", self.refresh)
        filters = QHBoxLayout()
        self.type_boxes = {}
        for t in ("domain", "host", "ip", "service", "url", "technology", "script", "asn", "external"):
            cb = QCheckBox(t)
            cb.setChecked(t not in ("script", "external"))
            cb.setStyleSheet(f"color: {theme.NODE_COLORS.get(t, '#888')};")
            cb.toggled.connect(self.refresh)
            self.type_boxes[t] = cb
            filters.addWidget(cb)
        filters.addStretch(1)
        self.info = QLabel("")
        self.info.setObjectName("Muted")
        filters.addWidget(self.info)
        self.body.addLayout(filters)
        split = QSplitter(Qt.Horizontal)
        self.scene = QGraphicsScene()
        self.view = GraphView(self.scene)
        self.detail = DetailView()
        split.addWidget(self.view)
        split.addWidget(self.detail)
        split.setSizes([1000, 330])
        self.body.addWidget(split, 1)

    def refresh(self):
        self.scene.clear()
        aid = self.state.assessment_id
        if not aid:
            self.info.setText("Select an assessment")
            return
        data = graph_for_ui(self.db, aid)
        allowed = {t for t, cb in self.type_boxes.items() if cb.isChecked()}
        nodes = [n for n in data["nodes"] if n["type"] in allowed]
        if len(nodes) > MAX_NODES:   # keep the riskiest / most connected part readable
            nodes.sort(key=lambda n: (-n["risk"], -n["findings"], n["type"] != "domain"))
            nodes = nodes[:MAX_NODES]
        ids = {n["id"] for n in nodes}
        edges = [e for e in data["edges"] if e["source"] in ids and e["target"] in ids]
        g = nx.Graph()
        g.add_nodes_from(ids)
        g.add_edges_from((e["source"], e["target"]) for e in edges)
        if not ids:
            self.info.setText("No relationships recorded for this assessment")
            return
        k = 2.2 / math.sqrt(max(len(ids), 1))
        pos = nx.spring_layout(g, k=k, iterations=60, seed=7, scale=60 * math.sqrt(len(ids)) + 200)
        items = {}
        for n in nodes:
            node = Node(n, self)
            x, y = pos[n["id"]]
            node.setPos(QPointF(x, y))
            self.scene.addItem(node)
            items[n["id"]] = node
        for e in edges:
            self.scene.addItem(Edge(items[e["source"]], items[e["target"]], e["rel"]))
        self.info.setText(f"{len(nodes)} nodes · {len(edges)} relationships"
                          + (f" (showing top {MAX_NODES})" if len(data['nodes']) > MAX_NODES else ""))
        self.fit()

    def fit(self):
        r = self.scene.itemsBoundingRect().adjusted(-40, -40, 40, 40)
        if not r.isEmpty():
            self.view.fitInView(r, Qt.KeepAspectRatio)

    def show_node(self, n: dict):
        aid = self.state.assessment_id
        label = n["label"]
        vulns = self.db.query("""SELECT severity, title, risk_score FROM vulnerabilities WHERE assessment_id=? AND status!='duplicate'
                                 AND (asset=? OR asset LIKE ? OR asset LIKE ?) ORDER BY risk_score DESC LIMIT 40""",
                              (aid, label, f"%://{label}%", f"{label}:%"))
        rels = self.db.query("""SELECT src_type, src, rel, dst_type, dst FROM relationships WHERE assessment_id=?
                                AND (src=? OR dst=?) LIMIT 60""", (aid, label, label))
        vh = "".join(f"<div><b style='color:{theme.SEVERITY_COLORS.get(v['severity'])}'>{v['severity'].upper()}</b> "
                     f"{html.escape(v['title'])} <span class='muted'>(risk {v['risk_score']})</span></div>" for v in vulns)
        rh = "".join(f"<div class='muted'>{html.escape(r['src'])} —{r['rel']}→ {html.escape(r['dst'])}</div>" for r in rels)
        self.detail.show_kv(label, [("Type", n["type"]), ("Asset risk", n["risk"]), ("Findings", n["findings"])],
                            f"<h3>Findings</h3>{vh or '<p class=muted>none</p>'}<h3>Relationships</h3>{rh}")
