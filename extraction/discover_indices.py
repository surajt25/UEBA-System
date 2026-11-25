

from extraction.es_client import es


def discover_indices():

    try:
        response = es.cat.indices(
            format="json",
            expand_wildcards="open"
        )

        print("\nAVAILABLE ELASTICSEARCH INDICES\n")

        for index in response:
            name = index.get("index", "")

            if name.startswith("."):
                continue

            print(
                f"Index: {name} | "
                f"Documents: {index.get('docs.count', 'N/A')} | "
                f"Size: {index.get('store.size', 'N/A')}"
            )

    except Exception as error:
        print("Error:", type(error).__name__, error)


if __name__ == "__main__":
    discover_indices()
