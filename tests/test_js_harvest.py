"""
Tests del modulo JSHarvester (mejora M18).

Cubre: extraccion de rutas de bundles .js, parseo de source maps,
deteccion de source maps expuestos, deduplicacion y filtrado por scope.
"""
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = str(Path(__file__).resolve().parents[1] / "scripts")
FIXTURES_DIR = str(Path(__file__).resolve().parent / "fixtures" / "js_bundle")
for p in (SCRIPTS_DIR, FIXTURES_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from pentesting.js_harvest import JSHarvester, HarvestedEndpoint


class TestJSHarvester(unittest.TestCase):
    """JSHarvester: extraccion de endpoints desde bundles JS."""

    def setUp(self):
        self.harvester = JSHarvester()
        self.fixture_dir = FIXTURES_DIR
    
    def test_extracts_routes_from_js_bundle(self):
        """Extrae rutas basicas de un bundle .js."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js")
        paths = [ep.path for ep in result.endpoints]
        self.assertIn('/api/v1/users', paths)
        self.assertIn('/admin/dashboard', paths)
        self.assertIn('/api/v1/config', paths)
    
    def test_extracts_template_literal_routes(self):
        """Extrae rutas con template literals (${id})."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js")
        paths = [ep.path for ep in result.endpoints]
        # La ruta con template literal deberia estar
        template_routes = [p for p in paths if '${' in p or '{' in p]
        self.assertGreater(len(template_routes), 0)
    
    def test_extracts_parameters(self):
        """Extrae parametros de rutas con {id} o ${id}."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js")
        for ep in result.endpoints:
            if 'users' in ep.path and ('{' in ep.path or '${' in ep.path):
                self.assertGreater(len(ep.parameters), 0)
    
    def test_rejects_external_urls(self):
        """Rechaza URLs externas (http://, https://)."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js")
        paths = [ep.path for ep in result.endpoints]
        for p in paths:
            self.assertFalse(p.startswith('http://'))
            self.assertFalse(p.startswith('https://'))
    
    def test_rejects_static_files(self):
        """Rechaza archivos estaticos (.png, .css, etc.)."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js")
        paths = [ep.path for ep in result.endpoints]
        for p in paths:
            self.assertFalse(p.endswith('.png'))
            self.assertFalse(p.endswith('.css'))
    
    def test_detects_source_map_exposure(self):
        """Detecta que el bundle referencia un source map."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js")
        self.assertGreater(len(result.source_map_exposures), 0)
    
    def test_parses_source_map(self):
        """Parsea source map y extrae rutas de sourcesContent."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js.map")
        self.assertGreater(len(result.source_map_exposures), 0)
        exposure = result.source_map_exposures[0]
        self.assertEqual(exposure.sources_count, 2)
        self.assertTrue(exposure.has_sources_content)
    
    def test_source_map_content_endpoints(self):
        """Extrae endpoints desde sourcesContent del source map."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js.map")
        paths = [ep.path for ep in result.endpoints]
        # Las rutas del sourcesContent deberian estar
        self.assertIn('/api/v1/products', paths)
    
    def test_source_map_content_source_type(self):
        """Endpoints de sourcesContent tienen source_type source_map_content."""
        result = self.harvester.harvest_file(f"{self.fixture_dir}/app.js.map")
        sm_eps = [ep for ep in result.endpoints if ep.source_type == 'source_map_content']
        self.assertGreater(len(sm_eps), 0)
    
    def test_harvest_directory_deduplicates(self):
        """Harvest de directorio deduplica endpoints por path."""
        result = self.harvester.harvest_directory(self.fixture_dir)
        paths = [ep.path for ep in result.endpoints]
        self.assertEqual(len(paths), len(set(paths)))
    
    def test_harvest_directory_scans_both_files(self):
        """Harvest de directorio escanea .js y .js.map."""
        result = self.harvester.harvest_directory(self.fixture_dir)
        self.assertEqual(result.files_scanned, 2)
    
    def test_summary_counts(self):
        """El resumen tiene contadores correctos."""
        result = self.harvester.harvest_directory(self.fixture_dir)
        summary = result.to_dict()['summary']
        self.assertEqual(summary['total_endpoints'], len(result.endpoints))
        self.assertEqual(summary['unique_paths'], len(set(e.path for e in result.endpoints)))
        self.assertEqual(summary['source_maps_exposed'], len(result.source_map_exposures))
    
    def test_nonexistent_file(self):
        """Archivo inexistente genera error."""
        result = self.harvester.harvest_file('/ruta/inexistente.js')
        self.assertGreater(len(result.errors), 0)
    
    def test_filter_by_scope(self):
        """filter_by_scope rechaza endpoints fuera de dominio."""
        endpoints = [
            HarvestedEndpoint(path='/api/users', source_file='test.js'),
            HarvestedEndpoint(path='https://evil.com/api/data', source_file='test.js'),
            HarvestedEndpoint(path='https://example.com/api/data', source_file='test.js'),
        ]
        filtered = self.harvester.filter_by_scope(endpoints, 'https://example.com')
        paths = [ep.path for ep in filtered]
        self.assertIn('/api/users', paths)
        self.assertIn('https://example.com/api/data', paths)
        self.assertNotIn('https://evil.com/api/data', paths)


if __name__ == '__main__':
    unittest.main()
