
"""
Elasticsearch connection manager for UEBA-VELOX.
Creates and manages a reusable authenticated Elasticsearch client.
"""

import threading
from typing import Optional

from elasticsearch import Elasticsearch

from config.settings import (
    settings,
    validate_elasticsearch_config
)


# 1. CREATE ELASTICSEARCH CLIENT

def create_es_client() -> Elasticsearch:
    """
    Create an authenticated Elasticsearch client
    using centralized application settings.
    """

    # Validate required configuration first.
    validate_elasticsearch_config()

    es_config = settings.elasticsearch

    client_options = {
        "basic_auth": (
            es_config.username,
            es_config.password
        ),

        "request_timeout": es_config.request_timeout,

        "max_retries": es_config.max_retries,

        "retry_on_timeout": es_config.retry_on_timeout,

        "verify_certs": es_config.verify_certs,
    }

    # Add CA certificate if configured.
    if es_config.ca_certs:
        client_options["ca_certs"] = es_config.ca_certs

    client = Elasticsearch(
        es_config.url,
        **client_options
    )

    return client


# 2. LAZY SHARED ELASTICSEARCH CLIENT

_client_lock = threading.Lock()
_es_client: Optional[Elasticsearch] = None


def get_es_client() -> Elasticsearch:
    """
    Return the shared Elasticsearch client, creating it lazily on first use.
    """

    global _es_client

    if _es_client is None:
        with _client_lock:
            if _es_client is None:
                _es_client = create_es_client()

    return _es_client


class _LazyElasticsearchClient:
    """
    Proxy that defers Elasticsearch client initialization until attribute access.
    Preserves backwards compatibility for modules importing `es`.
    """

    def __getattr__(self, name: str):
        return getattr(get_es_client(), name)


# Other application modules can import `es` or call `get_es_client()`.
# Connection and credential validation occur lazily on first operation.
es = _LazyElasticsearchClient()


# 3. CONNECTION TEST

def test_connection(client: Optional[Elasticsearch] = None) -> bool:
    """
    Test Elasticsearch connectivity and authentication.

    Does not close the shared client.
    """

    try:

        target_client = client if client is not None else get_es_client()
        info = target_client.info()

        print("\nELASTICSEARCH CONNECTION")
        print("=" * 50)

        print("Connection successful!")
        print("Node:", info["name"])
        print("Cluster:", info["cluster_name"])
        print("Version:", info["version"]["number"])

        return True

    except Exception as error:

        print("\nElasticsearch connection failed.")

        print("Error type:", type(error).__name__)

        # Do not print credentials or request headers.
        print(
            "Check endpoint, credentials, permissions "
            "and TLS configuration."
        )
        return False


# 4. CLIENT SHUTDOWN

def close_es_client() -> None:
    """
    Explicitly close the shared client during application shutdown.
    """

    global _es_client

    with _client_lock:
        if _es_client is not None:
            _es_client.close()
            _es_client = None
            print("Elasticsearch client closed.")


# 5. EXECUTION ENTRY POINT

if __name__ == "__main__":

    test_connection()
