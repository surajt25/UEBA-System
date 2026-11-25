

from extraction.es_client import es

FIELDS = [
    "winlog.event_data.Status",
    "winlog.event_data.SubStatus",
    "winlog.event_data.FailureReason",
    "winlog.event_data.LogonType",
    "winlog.event_data.IpAddress",
    "winlog.event_data.WorkstationName",
    "winlog.event_data.TargetUserName"
]


def inspect_fields():

    response = es.field_caps(
        index="logs-system.security-default",
        fields=FIELDS
    )

    print("\nAUTHENTICATION FIELD MAPPING")
    print("=" * 65)

    for field, types in response["fields"].items():

        print(f"\nField: {field}")

        for field_type, details in types.items():

            print("  Type:", field_type)
            print("  Searchable:", details.get("searchable"))
            print("  Aggregatable:", details.get("aggregatable"))

    print("\nField mapping inspection completed.")


if __name__ == "__main__":
    inspect_fields()
