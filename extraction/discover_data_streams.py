
from extraction.es_client import es


def discover_data_streams():

    try:
        response = es.indices.get_data_stream(name="*")

        data_streams = response.get("data_streams", [])

        print("\nAVAILABLE ELASTICSEARCH DATA STREAMS")
        print("=" * 65)

        for stream in data_streams:

            print(f"\nData stream: {stream['name']}")
            print(f"Generation: {stream.get('generation')}")

            indices = stream.get("indices", [])

            print(f"Backing indices: {len(indices)}")

            for index in indices:
                print(f"  - {index['index_name']}")

        print("\nTotal data streams:", len(data_streams))

    except Exception as error:

        print("\nData stream discovery failed.")
        print("Error type:", type(error).__name__)
        print("Details:", str(error))


if __name__ == "__main__":
    discover_data_streams()
