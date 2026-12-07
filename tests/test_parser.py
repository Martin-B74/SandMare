import json

from sandmare.parser import extract_sequence, parse_message


def test_parse_message():
    """Teste l'extraction clé/valeur depuis le texte brut d'un événement Sysmon."""
    raw_msg = "Process Create:\r\nProcessId: 100\r\nImage: C:\\malware.exe"
    parsed = parse_message(raw_msg)
    assert parsed["ProcessId"] == "100"
    assert parsed["Image"] == "C:\\malware.exe"
    assert parse_message("") == {}


def test_extract_sequence_with_compression(tmp_path):
    """Teste l'extraction chronologique et la compression des boucles d'appels Sysmon."""
    mock_events = [
        {
            "Id": 1,
            "TimeCreated": "2026-10-21T10:00:00Z",
            "Message": "ProcessId: 100\nParentProcessId: 4\nImage: C:\\malware.exe",
        },
        {"Id": 11, "TimeCreated": "2026-10-21T10:00:01Z", "Message": "ProcessId: 100"},
        {
            "Id": 11,
            "TimeCreated": "2026-10-21T10:00:02Z",
            "Message": "ProcessId: 100",
        },
        {"Id": 5, "TimeCreated": "2026-10-21T10:00:03Z", "Message": "ProcessId: 100"},
    ]

    test_file = tmp_path / "malware.json"
    with open(test_file, "w", encoding="utf-8") as f:
        json.dump(mock_events, f)

    seq = extract_sequence(test_file, compress_loops=True)
    assert seq == ["ProcessCreate", "FileCreate", "ProcessTerminate"]

    seq_no_compress = extract_sequence(test_file, compress_loops=False)
    assert seq_no_compress == [
        "ProcessCreate",
        "FileCreate",
        "FileCreate",
        "ProcessTerminate",
    ]
