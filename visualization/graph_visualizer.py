"""
Graph Visualizer
Generates interactive HTML graph visualizations using PyVis.
Enhanced with Repository, Leak, and Correlation node types.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict

from pyvis.network import Network

from graph.neo4j_client import get_graph

logger = logging.getLogger(__name__)

# ── Node styling ─────────────────────────────────────────────────────
NODE_STYLES: Dict[str, Dict[str, Any]] = {
    "Person":       {"color": "#6C63FF", "size": 45, "shape": "dot",        "font": {"color": "#ffffff", "size": 16}},
    "Platform":     {"color": "#00D4AA", "size": 30, "shape": "dot",        "font": {"color": "#ffffff", "size": 12}},
    "Username":     {"color": "#FF6B6B", "size": 22, "shape": "dot",        "font": {"color": "#ffffff", "size": 11}},
    "Email":        {"color": "#FFA726", "size": 22, "shape": "dot",        "font": {"color": "#ffffff", "size": 11}},
    "Phone":        {"color": "#42A5F5", "size": 22, "shape": "dot",        "font": {"color": "#ffffff", "size": 11}},
    "SocialLink":   {"color": "#AB47BC", "size": 20, "shape": "dot",        "font": {"color": "#ffffff", "size": 10}},
    "APIKey":       {"color": "#EF5350", "size": 25, "shape": "triangle",   "font": {"color": "#ffffff", "size": 11}},
    "Repository":   {"color": "#78909C", "size": 22, "shape": "square",     "font": {"color": "#ffffff", "size": 10}},
    "Leak":         {"color": "#FF1744", "size": 28, "shape": "diamond",    "font": {"color": "#ffffff", "size": 12}},
    "Correlation":  {"color": "#FFD54F", "size": 18, "shape": "star",       "font": {"color": "#ffffff", "size": 10}},
}

EDGE_COLORS: Dict[str, str] = {
    "OWNS":            "#6C63FF",
    "POSTED_ON":       "#00D4AA",
    "LINKED_TO":       "#AB47BC",
    "EXPOSED_IN":      "#EF5350",
    "MENTIONED_IN":    "#FFA726",
    "HAS_USERNAME":    "#FF6B6B",
    "HAS_EMAIL":       "#FFA726",
    "HAS_PHONE":       "#42A5F5",
    "HAS_SOCIAL":      "#AB47BC",
    "HAS_APIKEY":      "#EF5350",
    "FOUND_ON":        "#00D4AA",
    "CORRELATES_WITH": "#FFD54F",
}


def generate_graph_html(scan_id: str, output_dir: str = "static/graphs") -> str:
    """Generate an interactive PyVis graph HTML file and return the file path."""

    os.makedirs(output_dir, exist_ok=True)
    filepath = os.path.join(output_dir, f"{scan_id}.html")

    graph_data = get_graph(scan_id).get_all()

    net = Network(
        height="650px",
        width="100%",
        bgcolor="#0a0a1a",
        font_color="#ffffff",
        directed=True,
        notebook=False,
    )

    net.set_options("""
    {
        "physics": {
            "forceAtlas2Based": {
                "gravitationalConstant": -100,
                "centralGravity": 0.01,
                "springLength": 140,
                "springConstant": 0.06,
                "damping": 0.4
            },
            "solver": "forceAtlas2Based",
            "stabilization": {
                "enabled": true,
                "iterations": 250
            }
        },
        "interaction": {
            "hover": true,
            "tooltipDelay": 100,
            "zoomView": true,
            "dragView": true
        },
        "edges": {
            "smooth": {
                "type": "continuous"
            }
        }
    }
    """)

    # ── Add nodes ────────────────────────────────────────────────────
    for node in graph_data["nodes"]:
        node_id = node["id"]
        label_type = node.get("label", "Unknown")
        style = NODE_STYLES.get(label_type, {"color": "#888888", "size": 18, "shape": "dot", "font": {"color": "#ffffff"}})

        display = _node_label(node, label_type)

        net.add_node(
            node_id,
            label=display,
            title=_node_tooltip(node, label_type),
            **style,
        )

    # ── Add edges ────────────────────────────────────────────────────
    for edge in graph_data["edges"]:
        rel_type = edge.get("type", "RELATED")
        color = EDGE_COLORS.get(rel_type, "#555555")
        net.add_edge(
            edge["from"],
            edge["to"],
            title=rel_type,
            color=color,
            width=2,
            arrows="to",
        )

    net.save_graph(filepath)
    _patch_html(filepath)

    logger.info("Graph visualization saved to %s", filepath)
    return filepath


def _node_label(node: dict, label_type: str) -> str:
    icons = {
        "Person": "👤", "Platform": "🌐", "Username": "@",
        "Email": "✉", "Phone": "📱", "SocialLink": "🔗",
        "APIKey": "🔑", "Repository": "📦", "Leak": "💀",
        "Correlation": "🔄",
    }
    icon = icons.get(label_type, "●")

    if label_type == "Person":
        return f"{icon} {node.get('input_query', 'Target')}"
    if label_type == "Platform":
        return f"{icon} {node.get('name', '')}"
    if label_type == "Username":
        return f"{icon}{node.get('value', '')}"
    if label_type == "Email":
        return f"{icon} {node.get('value', '')}"
    if label_type == "Phone":
        return f"{icon} {node.get('value', '')}"
    if label_type == "SocialLink":
        return f"{icon} {node.get('platform', 'Link')}"
    if label_type == "APIKey":
        return f"{icon} {node.get('service', 'Key')}"
    if label_type == "Repository":
        return f"{icon} {node.get('name', 'Repo')}"
    if label_type == "Leak":
        return f"{icon} {node.get('name', 'Breach')}"
    if label_type == "Correlation":
        return f"{icon} {node.get('type', 'Link')}"
    return str(node.get("value", node.get("id", "")))


def _node_tooltip(node: dict, label_type: str) -> str:
    lines = [f"<b>{label_type}</b>"]
    skip = {"id", "label", "scan_id"}
    for k, v in node.items():
        if k not in skip and v:
            lines.append(f"{k}: {v}")
    return "<br>".join(lines)


def _patch_html(filepath: str):
    """Minor patches to the generated HTML for better embedding."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            html = f.read()
        html = html.replace("border: 1px solid lightgray;", "border: none;")
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)
    except Exception:
        pass
