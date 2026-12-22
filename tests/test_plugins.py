"""
Tests del modulo PluginManager.

Cubre: carga de plugins desde directorio, carga individual,
validacion de plugins invalidos, y lista de plugins.
"""
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
FIXTURES_DIR = str(Path(__file__).resolve().parent / "fixtures" / "plugins")
for p in (SCRIPTS_DIR, FIXTURES_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from core.plugins import PluginManager, PluginInfo, create_example_plugin


class TestPluginManager(unittest.TestCase):
    """PluginManager: carga y gestion de plugins."""
    
    def setUp(self):
        self.manager = PluginManager()
        self.fixtures_dir = FIXTURES_DIR
    
    def test_load_from_directory(self):
        """Carga plugins desde un directorio."""
        infos = self.manager.load_from_directory(self.fixtures_dir)
        self.assertGreater(len(infos), 0)
    
    def test_load_valid_plugin(self):
        """Carga un plugin valido con get_rules()."""
        info = self.manager.load_plugin(f"{self.fixtures_dir}/test_plugin.py")
        self.assertIsNotNone(info)
        self.assertTrue(info.loaded)
        self.assertEqual(info.rules_count, 2)
        self.assertIsNone(info.error)
    
    def test_load_invalid_plugin(self):
        """Plugin sin get_rules() falla con error."""
        info = self.manager.load_plugin(f"{self.fixtures_dir}/invalid_plugin.py")
        self.assertIsNotNone(info)
        self.assertFalse(info.loaded)
        self.assertIsNotNone(info.error)
        self.assertIn("get_rules", info.error)
    
    def test_load_nonexistent_plugin(self):
        """Plugin inexistente retorna None."""
        info = self.manager.load_plugin("/ruta/inexistente.py")
        self.assertIsNone(info)
    
    def test_get_all_rules(self):
        """get_all_rules retorna todas las reglas cargadas."""
        self.manager.load_plugin(f"{self.fixtures_dir}/test_plugin.py")
        rules = self.manager.get_all_rules()
        self.assertEqual(len(rules), 2)
    
    def test_list_plugins(self):
        """list_plugins retorna info de plugins como dicts."""
        self.manager.load_from_directory(self.fixtures_dir)
        plugins = self.manager.list_plugins()
        self.assertGreater(len(plugins), 0)
        for p in plugins:
            self.assertIn('name', p)
            self.assertIn('loaded', p)
            self.assertIn('rules_count', p)
    
    def test_clear(self):
        """clear() limpia plugins y reglas."""
        self.manager.load_plugin(f"{self.fixtures_dir}/test_plugin.py")
        self.assertGreater(len(self.manager.get_all_rules()), 0)
        self.manager.clear()
        self.assertEqual(len(self.manager.get_all_rules()), 0)
        self.assertEqual(len(self.manager.plugins), 0)
    
    def test_directory_not_exists(self):
        """Directorio inexistente retorna lista vacia."""
        infos = self.manager.load_from_directory("/ruta/inexistente")
        self.assertEqual(len(infos), 0)
    
    def test_skips_underscore_files(self):
        """Los archivos que empiezan con _ se ignoran."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Crear un plugin valido
            create_example_plugin(f"{tmpdir}/valid.py")
            # Crear un plugin con _ (deberia ignorarse)
            Path(f"{tmpdir}/_private.py").write_text("def get_rules(): return []")
            
            manager = PluginManager()
            infos = manager.load_from_directory(tmpdir)
            names = [i.name for i in infos]
            self.assertIn('valid', names)
            self.assertNotIn('_private', names)


class TestCreateExamplePlugin(unittest.TestCase):
    """create_example_plugin genera un plugin funcional."""
    
    def test_creates_valid_plugin(self):
        """El plugin de ejemplo se puede cargar."""
        with tempfile.TemporaryDirectory() as tmpdir:
            plugin_path = f"{tmpdir}/example.py"
            create_example_plugin(plugin_path)
            
            self.assertTrue(Path(plugin_path).exists())
            
            manager = PluginManager()
            info = manager.load_plugin(plugin_path)
            self.assertIsNotNone(info)
            self.assertTrue(info.loaded)
            self.assertEqual(info.rules_count, 1)


if __name__ == '__main__':
    unittest.main()
