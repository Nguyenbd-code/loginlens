import json

from loginlens.cli import main, summarize
from loginlens.parser import parse_lines


def test_generate_writes_log_and_truth(tmp_path, capsys):
    out, truth = tmp_path / "auth.log", tmp_path / "truth.json"
    assert main(["generate", "--out", str(out), "--truth", str(truth), "--seed", "3"]) == 0
    assert out.read_text().count("\n") > 100
    assert len(json.loads(truth.read_text())) == 3
    assert "Wrote" in capsys.readouterr().out


def test_summary_reports_counts(tmp_path, capsys):
    out = tmp_path / "auth.log"
    main(["generate", "--out", str(out)])
    capsys.readouterr()
    assert main(["summary", str(out), "--year", "2026"]) == 0
    text = capsys.readouterr().out
    assert "Login attempts:" in text
    assert "Top 5 IPs by failed attempts:" in text


def test_summary_missing_file(tmp_path, capsys):
    assert main(["summary", str(tmp_path / "nope.log")]) == 1
    assert "no such file" in capsys.readouterr().err


def test_summary_top_ip_is_the_biggest_attacker():
    lines = (
        ["Oct 19 04:01:0%d web01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2" % i for i in range(5)]
        + ["Oct 19 04:02:00 web01 sshd[2]: Failed password for root from 192.0.2.9 port 1 ssh2"]
    )
    text = summarize(list(parse_lines(lines, default_year=2026)), top=1)
    assert "203.0.113.5  5" in text
    assert "192.0.2.9" not in text


def test_summary_counts_invalid_user_guess_once():
    lines = [
        "Oct 19 04:01:00 web01 sshd[1]: Invalid user oracle from 198.51.100.7 port 4000",
        "Oct 19 04:01:01 web01 sshd[1]: Failed password for invalid user oracle from 198.51.100.7 port 4000 ssh2",
    ]
    text = summarize(list(parse_lines(lines, default_year=2026)))
    assert "Login attempts:   1" in text
    assert "198.51.100.7  1" in text


def test_summary_of_empty_log():
    assert summarize([]) == "No SSH login attempts found."


def test_detect_prints_alerts(tmp_path, capsys):
    out = tmp_path / "auth.log"
    main(["generate", "--out", str(out)])
    capsys.readouterr()
    assert main(["detect", str(out), "--year", "2026"]) == 0
    text = capsys.readouterr().out
    assert "[CRITICAL] success_after_failures" in text
    assert "password_spray" in text
    assert "MITRE ATT&CK: T1110.003 Brute Force: Password Spraying" in text


def test_detect_json(tmp_path, capsys):
    out = tmp_path / "auth.log"
    main(["generate", "--out", str(out)])
    capsys.readouterr()
    main(["detect", str(out), "--year", "2026", "--json"])
    alerts = json.loads(capsys.readouterr().out)
    assert {a["rule"] for a in alerts} == {"brute_force", "password_spray", "success_after_failures"}
    assert all(a["mitre"] and a["mitre"][0]["id"].startswith("T1110") for a in alerts)


def test_detect_clean_log(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("Oct 19 09:15:00 web01 sshd[2]: Accepted publickey for brandon from 10.0.0.5 port 2 ssh2\n")
    main(["detect", str(log), "--year", "2026"])
    assert capsys.readouterr().out.strip() == "No alerts."


def test_evaluate_passes_on_generated_log(tmp_path, capsys):
    out, truth = tmp_path / "auth.log", tmp_path / "truth.json"
    main(["generate", "--out", str(out), "--truth", str(truth), "--seed", "9"])
    capsys.readouterr()
    assert main(["evaluate", str(out), str(truth), "--year", "2026"]) == 0
    assert "Detected 3/3 planted attacks, 0 false positive(s)" in capsys.readouterr().out


def test_evaluate_fails_when_attack_missed(tmp_path, capsys):
    log, truth = tmp_path / "auth.log", tmp_path / "truth.json"
    log.write_text("Oct 19 09:15:00 web01 sshd[2]: Accepted publickey for brandon from 10.0.0.5 port 2 ssh2\n")
    truth.write_text('[{"kind": "brute_force", "src_ip": "203.0.113.5"}]')
    assert main(["evaluate", str(log), str(truth), "--year", "2026"]) == 2
    assert "[MISSED]" in capsys.readouterr().out


def test_evaluate_missing_truth_file(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("")
    assert main(["evaluate", str(log), str(tmp_path / "nope.json")]) == 1


def test_report_writes_html(tmp_path, capsys):
    log, out = tmp_path / "auth.log", tmp_path / "out" / "report.html"
    main(["generate", "--out", str(log)])
    capsys.readouterr()
    assert main(["report", str(log), "--out", str(out), "--year", "2026", "--title", "web01 logins"]) == 0
    page = out.read_text()
    assert "<title>web01 logins</title>" in page
    assert "success after failures" in page
    assert "Wrote report to" in capsys.readouterr().out


def test_report_missing_file(tmp_path, capsys):
    assert main(["report", str(tmp_path / "nope.log")]) == 1
    assert "no such file" in capsys.readouterr().err
