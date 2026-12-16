"""
Unit tests for Stage 1 configuration validation and lazy client behavior.
Runs strictly offline with no Elasticsearch or production database access.
"""

import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from config import settings as settings_module
from config.settings import (
    AppConfig,
    ElasticsearchConfig,
    validate_elasticsearch_config,
)


class TestStage1ConfigAndLazyInit(unittest.TestCase):

    def test_production_requires_https_and_verify_certs(self):
        http_prod = AppConfig(
            environment="production",
            elasticsearch=ElasticsearchConfig(
                url="http://es.internal:9200",
                username="reader",
                password="secret",
                verify_certs=True,
            ),
        )
        with patch.object(settings_module, "settings", http_prod):
            with self.assertRaisesRegex(ValueError, "https://"):
                validate_elasticsearch_config()

        noverify_prod = AppConfig(
            environment="production",
            elasticsearch=ElasticsearchConfig(
                url="https://es.internal:9200",
                username="reader",
                password="secret",
                verify_certs=False,
            ),
        )
        with patch.object(settings_module, "settings", noverify_prod):
            with self.assertRaisesRegex(ValueError, "VERIFY_CERTS"):
                validate_elasticsearch_config()

        valid_prod = AppConfig(
            environment="production",
            elasticsearch=ElasticsearchConfig(
                url="https://es.internal:9200",
                username="reader",
                password="secret",
                verify_certs=True,
            ),
        )
        with patch.object(settings_module, "settings", valid_prod):
            validate_elasticsearch_config()

    def test_es_client_import_is_lazy(self):
        sys.modules.pop("extraction.es_client", None)
        with patch.object(settings_module, "settings", AppConfig(
            environment="development",
            elasticsearch=ElasticsearchConfig(url="", username="", password=""),
        )):
            es_mod = importlib.import_module("extraction.es_client")
            self.assertIsNone(es_mod._es_client)
            with self.assertRaises(ValueError):
                es_mod.get_es_client()

    def test_checkpoint_manager_import_does_not_create_db(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_db = Path(tmpdir) / "nonexistent" / "ingestion.db"
            cfg = AppConfig()
            object.__setattr__(cfg.ingestion, "checkpoint_db_path", missing_db)
            sys.modules.pop("storage.checkpoint_manager", None)
            with patch.object(settings_module, "settings", cfg):
                cm_mod = importlib.import_module("storage.checkpoint_manager")
                self.assertIsNone(cm_mod._default_checkpoint_manager)
                self.assertFalse(missing_db.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
