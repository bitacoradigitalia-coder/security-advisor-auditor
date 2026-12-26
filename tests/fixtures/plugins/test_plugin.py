"""Plugin de ejemplo para tests del PluginManager."""

from static_analysis.regex_rules import Rule


def get_rules():
    return [
        Rule(
            rule_id="TEST001",
            title="Regla de prueba",
            category="test",
            severity="low",
            confidence="high",
            pattern=r"test_pattern",
            message="Patron de prueba detectado",
        ),
        Rule(
            rule_id="TEST002",
            title="Otra regla de prueba",
            category="test",
            severity="info",
            confidence="low",
            pattern=r"another_test",
            message="Otro patron de prueba",
        ),
    ]
