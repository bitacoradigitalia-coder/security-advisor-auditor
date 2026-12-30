"""Reglas de aprobacion para el gate human-in-the-loop (Fase 4 ARTEX).

Tipos: ``string`` (contiene el patron), ``regex`` (busqueda regex) y
``argv_prefix`` (prefijo de argv exacto, solo commands simples: pipes,
redirecciones y substituciones no heredan el match). Prioridad de
evaluacion: deny > ask > allow; si no hay regla que matchee, la decision
por defecto es ``ask``.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Optional

RULE_TYPES = ("string", "regex", "argv_prefix")
EFFECTS = ("allow", "deny", "ask")
SHELL_OPERATORS = ("|", "&", ";", "<", ">", "`", "$(", "${")


@dataclass
class ApprovalRule:
    id: Optional[int]
    type: str
    pattern: str
    effect: str
    created_by: str = "system"

    def matches(self, command: str) -> bool:
        if self.type == "string":
            return self.pattern in command
        if self.type == "regex":
            try:
                return re.search(self.pattern, command) is not None
            except re.error:
                return False
        if self.type == "argv_prefix":
            return argv_prefix_matches(self.pattern, command)
        return False


def argv_prefix_matches(pattern: str, command: str) -> bool:
    if any(op in command for op in SHELL_OPERATORS):
        return False
    try:
        tokens = shlex.split(command)
        prefix = shlex.split(pattern)
    except ValueError:
        return False
    if not prefix or len(tokens) < len(prefix):
        return False
    return tokens[: len(prefix)] == prefix


def evaluate_rules(rules: list[ApprovalRule], command: str) -> str:
    matched = {rule.effect for rule in rules if rule.matches(command)}
    if "deny" in matched:
        return "deny"
    if "ask" in matched:
        return "ask"
    if "allow" in matched:
        return "allow"
    return "ask"
