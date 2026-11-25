
import os
from dotenv import load_dotenv
from elasticsearch import Elasticsearch

load_dotenv()

ES_URL = os.getenv("ELASTICSEARCH_URL")
ES_USERNAME = os.getenv("ELASTICSEARCH_USERNAME")
ES_PASSWORD = os.getenv("ELASTICSEARCH_PASSWORD")
ES_CA_CERTS = os.getenv("ELASTICSEARCH_CA_CERTS")

if not all([ES_URL, ES_USERNAME, ES_PASSWORD]):
    raise ValueError("Missing Elasticsearch configuration in .env")

client_options = {
    "basic_auth": (ES_USERNAME, ES_PASSWORD),
    "request_timeout": 30,
}

# Use the company's CA certificate if one is provided.
if ES_CA_CERTS:
    client_options["ca_certs"] = ES_CA_CERTS

es = Elasticsearch(ES_URL, **client_options)


def test_connection():
    try:
        info = es.info()

        print("Connection successful!")
        print("Node:", info["name"])
        print("Cluster:", info["cluster_name"])
        print("Version:", info["version"]["number"])

    except Exception as error:
        print("Connection failed:", type(error).__name__)
        print("Check endpoint, credentials, permissions and TLS configuration.")

    finally:
        es.close()


if __name__ == "__main__":
    test_connection()
