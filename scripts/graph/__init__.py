"""Grafos de conocimiento (Fase 1 del roadmap ARTEX).

Provee persistencia SQLite con dos grafos enlazados:

- ``asset graph``: activos compartidos entre tareas (dominios, IPs, servicios,
  apps y endpoints) con jerarquia padre-hijo y scope por company.
- ``exploration graph``: razonamiento y progreso por tarea (goal, intent,
  fact, finding, hint) con aristas de linaje y anchors hacia assets.

Ver ``docs/artex-roadmap.md`` para el plan completo de fases.
"""

from .db import GraphDB
from .assets import AssetGraph
from .exploration import ExplorationGraph

__all__ = ["GraphDB", "AssetGraph", "ExplorationGraph"]
