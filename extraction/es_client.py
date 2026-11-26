
"""
Elasticsearch connection manager for UEBA-VELOX.
Creates and manages a reusable authenticated Elasticsearch client.
"""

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


# 2. SHARED ELASTICSEARCH CLIENT

# Other application modules can import this client.
# The same client instance is reused across modules.

es = create_es_client()


# 3. CONNECTION TEST

def test_connection() -> bool:
    """
    Test Elasticsearch connectivity and authentication.

    Does not close the shared client.
    """

    try:

        info = es.info()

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
    Explicitly close the shared client during
    application shutdown.
    """

    es.close()

    print("Elasticsearch client closed.")


# 5. EXECUTION ENTRY POINT

if __name__ == "__main__":

    test_connection()
