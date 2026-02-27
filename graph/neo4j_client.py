"""
Neo4j Client
Provides a thin wrapper around the official Neo4j driver.
Falls back to an in-memory dict-based store when Neo4j is unavailable.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from config import settings

logger = logging.getLogger(__name__)

# ── Try importing neo4j; graceful fallback ───────────────────────────
_driver = None
_USE_NEO4J = False

if not settings.use_in_memory:
    try:
        from neo4j import GraphDatabase
        _driver = GraphDatabase.driver(
            settings.neo4j_uri,
            auth=(settings.neo4j_user, settings.neo4j_password),
        )
        _USE_NEO4J = True
        logger.info("Connected to Neo4j at %s", settings.neo4j_uri)
    except Exception as exc:
        logger.warning("Neo4j unavailable (%s) — using in-memory graph", exc)


# ══════════════════════════════════════════════════════════════════════
# In-memory fallback graph store
# ══════════════════════════════════════════════════════════════════════
class InMemoryGraph:
    """Simple in-memory graph for demo / hackathon mode."""

    def __init__(self):
        self.nodes: List[Dict[str, Any]] = []
        self.edges: List[Dict[str, Any]] = []
        self._id_counter = 0

    def add_node(self, label: str, properties: dict) -> int:
        self._id_counter += 1
        node = {"id": self._id_counter, "label": label, **properties}
        self.nodes.append(node)
        return self._id_counter

    def add_edge(self, from_id: int, to_id: int, rel_type: str, properties: dict | None = None):
        self.edges.append({
            "from": from_id,
            "to": to_id,
            "type": rel_type,
            **(properties or {}),
        })

    def get_all(self) -> dict:
        return {"nodes": self.nodes, "edges": self.edges}

    def clear(self):
        self.nodes.clear()
        self.edges.clear()
        self._id_counter = 0


# Per-scan graph instances
_graphs: Dict[str, InMemoryGraph] = {}


def get_graph(scan_id: str) -> InMemoryGraph:
    """Get or create the in-memory graph for a scan."""
    if scan_id not in _graphs:
        _graphs[scan_id] = InMemoryGraph()
    return _graphs[scan_id]


# ══════════════════════════════════════════════════════════════════════
# Neo4j operations (used when _USE_NEO4J is True)
# ══════════════════════════════════════════════════════════════════════
def run_cypher(query: str, params: dict | None = None) -> list:
    """Execute a Cypher query and return results as list of dicts."""
    if not _USE_NEO4J or _driver is None:
        return []
    with _driver.session() as session:
        result = session.run(query, params or {})
        return [record.data() for record in result]


def create_person_node(scan_id: str, query: str) -> int | str:
    """Create the root Person node for a scan."""
    if _USE_NEO4J:
        records = run_cypher(
            "CREATE (p:Person {scan_id: $scan_id, input_query: $query, created_at: datetime()}) RETURN id(p) AS id",
            {"scan_id": scan_id, "query": query},
        )
        return records[0]["id"] if records else -1
    else:
        g = get_graph(scan_id)
        return g.add_node("Person", {"input_query": query, "scan_id": scan_id})


def create_identifier_node(scan_id: str, label: str, properties: dict) -> int | str:
    """Create an identifier node (Username, Email, Phone, etc.)."""
    if _USE_NEO4J:
        props_str = ", ".join(f"{k}: ${k}" for k in properties)
        records = run_cypher(
            f"CREATE (n:{label} {{{props_str}, scan_id: $scan_id}}) RETURN id(n) AS id",
            {**properties, "scan_id": scan_id},
        )
        return records[0]["id"] if records else -1
    else:
        g = get_graph(scan_id)
        return g.add_node(label, properties)


def create_relationship(scan_id: str, from_id: int, to_id: int, rel_type: str):
    """Create a relationship between two nodes."""
    if _USE_NEO4J:
        run_cypher(
            f"MATCH (a), (b) WHERE id(a) = $from_id AND id(b) = $to_id CREATE (a)-[:{rel_type}]->(b)",
            {"from_id": from_id, "to_id": to_id},
        )
    else:
        g = get_graph(scan_id)
        g.add_edge(from_id, to_id, rel_type)
