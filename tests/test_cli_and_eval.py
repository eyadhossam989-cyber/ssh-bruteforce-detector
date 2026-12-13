import json
import pandas as pd
from ssh_detector.cli import main
from ssh_detector.synth import generate
from ssh_detector.evaluate import metrics


def test_generator_is_reproducible_and_seed_dependent():
    assert generate(5)[0] == generate(5)[0]
    assert generate(5)[0] != generate(6)[0]

def test_generator_uses_only_reserved_documentation_ranges():
    import re
    ips = set(re.findall(r"from (\d+\.\d+\.\d+)\.", "\n".join(generate(3)[0])))
    ips.discard("999.1.1")  # deliberately invalid IP planted to test the parser
    assert ips <= {"198.51.100", "192.0.2", "203.0.113"}

def test_metrics_function_known_values():
    lab = pd.DataFrame({"ip": list("abcd"), "label": ["malicious", "malicious", "benign", "benign"]})
    m = metrics({"a", "c"}, lab)
    assert (m["TP"], m["FP"], m["FN"], m["TN"]) == (1, 1, 1, 1) and m["f1"] == 0.5

def test_cli_detect_end_to_end(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text("\n".join(f"Nov  1 03:00:{i:02d} h sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2" for i in range(8)) + "\nbad line\n")
    rc = main(["detect", str(log), "--out", str(tmp_path / "o")])
    assert rc == 0
    data = json.loads((tmp_path / "o" / "alerts.json").read_text())
    assert any(a["type"] == "BRUTE_FORCE" for a in data)
    assert (tmp_path / "o" / "alerts.csv").exists() and "malformed" in (tmp_path / "o" / "case_report.md").read_text().lower()

def test_cli_missing_file_exit_code_2(capsys):
    assert main(["detect", "does_not_exist.log"]) == 2
    assert "not found" in capsys.readouterr().err

def test_cli_invalid_threshold_exit_code_2(tmp_path, capsys):
    log = tmp_path / "a.log"; log.write_text("")
    assert main(["detect", str(log), "--threshold", "0", "--out", str(tmp_path / "o")]) == 2

def test_cli_search(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text("Nov  1 03:00:00 h sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2\n")
    assert main(["search", str(log), "--ip", "203.0.113.5"]) == 0
    assert "1 matching events" in capsys.readouterr().out
