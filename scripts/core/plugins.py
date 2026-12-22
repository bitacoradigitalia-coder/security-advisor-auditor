"""
Plugin System for Security Advisor Auditor v2.3.

Permite que usuarios agreguen reglas de deteccion propias sin modificar
el core. Los plugins son archivos Python en un directorio que definen
reglas usando la API publica del RuleEngine.

Estructura de un plugin:
    # mi_plugin.py
    from scripts.static_analysis.regex_rules import Rule
    
    def get_rules():
        return [
            Rule(
                rule_id="CUSTOM001",
                title="Mi regla custom",
                category="custom",
                severity="high",
                confidence="high",
                pattern=r"mi_patron_regex",
                message="Detectado patron custom",
                remediation="Corregir el patron",
            ),
        ]

Uso:
    from scripts.core.plugins import PluginManager

    manager = PluginManager()
    manager.load_from_directory("./plugins")
    rules = manager.get_all_rules()

CLI:
    python scripts/audit.py plugins list --plugins-dir ./plugins
    python scripts/audit.py scan ./target --plugins-dir ./plugins
"""

import importlib.util
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable


@dataclass
class PluginInfo:
    """Informacion de un plugin cargado."""
    name: str
    file_path: str
    rules_count: int = 0
    loaded: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'name': self.name,
            'file_path': self.file_path,
            'rules_count': self.rules_count,
            'loaded': self.loaded,
            'error': self.error,
        }


class PluginManager:
    """
    Gestor de plugins de reglas custom.

    Carga reglas desde archivos Python en un directorio de plugins.
    Cada plugin debe exponer una funcion `get_rules()` que retorne
    una lista de objetos Rule.
    """

    def __init__(self) -> None:
        self.plugins: Dict[str, PluginInfo] = {}
        self._rules: List[Any] = []
    
    def load_from_directory(self, plugins_dir: str) -> List[PluginInfo]:
        """
        Carga todos los plugins desde un directorio.
        
        Args:
            plugins_dir: Ruta al directorio de plugins
        
        Returns:
            Lista de PluginInfo de los plugins cargados
        """
        root = Path(plugins_dir)
        if not root.exists():
            return []
        
        for py_file in sorted(root.glob('*.py')):
            if py_file.name.startswith('_'):
                continue
            self.load_plugin(str(py_file))
        
        return list(self.plugins.values())
    
    def load_plugin(self, file_path: str) -> Optional[PluginInfo]:
        """
        Carga un plugin individual desde un archivo .py.
        
        Args:
            file_path: Ruta al archivo .py del plugin
        
        Returns:
            PluginInfo o None si fallo
        """
        path = Path(file_path)
        if not path.exists() or path.suffix != '.py':
            return None
        
        name = path.stem
        info = PluginInfo(name=name, file_path=str(path))
        
        try:
            # Cargar el modulo dinamicamente
            spec = importlib.util.spec_from_file_location(name, str(path))
            if spec is None or spec.loader is None:
                info.error = "No se pudo crear el spec del modulo"
                self.plugins[name] = info
                return info
            
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            
            # Buscar la funcion get_rules()
            if not hasattr(module, 'get_rules'):
                info.error = "El plugin no exponen la funcion get_rules()"
                self.plugins[name] = info
                return info
            
            rules = module.get_rules()
            if not isinstance(rules, list):
                info.error = "get_rules() debe retornar una lista"
                self.plugins[name] = info
                return info
            
            self._rules.extend(rules)
            info.rules_count = len(rules)
            info.loaded = True
            self.plugins[name] = info
            return info
            
        except Exception as e:
            info.error = f"{type(e).__name__}: {e}"
            self.plugins[name] = info
            return info
    
    def get_all_rules(self) -> List[Any]:
        """Retorna todas las reglas de todos los plugins cargados."""
        return list(self._rules)
    
    def get_rules_by_plugin(self, plugin_name: str) -> List[Any]:
        """Retorna las reglas de un plugin especifico."""
        info = self.plugins.get(plugin_name)
        if not info or not info.loaded:
            return []
        # Recargar el modulo para obtener sus reglas
        try:
            spec = importlib.util.spec_from_file_location(plugin_name, info.file_path)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module.get_rules()
        except Exception:
            pass
        return []
    
    def list_plugins(self) -> List[Dict[str, Any]]:
        """Retorna la lista de plugins como dicts."""
        return [p.to_dict() for p in self.plugins.values()]
    
    def clear(self) -> None:
        """Limpia todos los plugins y reglas cargadas."""
        self.plugins.clear()
        self._rules.clear()


def create_example_plugin(path: str) -> None:
    """
    Crea un plugin de ejemplo en el path dado.
    Util para que usuarios tengan un template.
    """
    content = '''"""Plugin de ejemplo para Security Advisor Auditor.

Copia este archivo a tu directorio de plugins y modifícalo.
"""
from scripts.static_analysis.regex_rules import Rule


def get_rules():
    return [
        Rule(
            rule_id="CUSTOM001",
            title="Ejemplo: deteccion de patron custom",
            category="custom",
            severity="medium",
            confidence="medium",
            pattern=r"mi_patron_aquí",
            message="Sedetecto el patron custom",
            remediation="Revisar y corregir el codigo",
            tags=["custom", "plugin"],
        ),
    ]
'''
    Path(path).write_text(content, encoding='utf-8')
