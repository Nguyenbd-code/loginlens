import re

from loginlens.detect import BRUTE_FORCE, PASSWORD_SPRAY, SUCCESS_AFTER_FAILURES
from loginlens.mitre import TECHNIQUES, techniques_for


def test_every_rule_is_mapped():
    for rule in (BRUTE_FORCE, PASSWORD_SPRAY, SUCCESS_AFTER_FAILURES):
        assert techniques_for(rule), rule


def test_known_mappings():
    assert [t.id for t in techniques_for(BRUTE_FORCE)] == ["T1110.001"]
    assert [t.id for t in techniques_for(PASSWORD_SPRAY)] == ["T1110.003"]
    assert [t.id for t in techniques_for(SUCCESS_AFTER_FAILURES)] == ["T1110.001", "T1078.003"]


def test_ids_are_well_formed():
    for techniques in TECHNIQUES.values():
        for t in techniques:
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", t.id), t.id
            assert t.name and t.tactic


def test_url_points_at_the_sub_technique_page():
    t = techniques_for(PASSWORD_SPRAY)[0]
    assert t.url == "https://attack.mitre.org/techniques/T1110/003/"


def test_unknown_rule_has_no_techniques():
    assert techniques_for("not_a_rule") == ()


def test_to_dict():
    d = techniques_for(BRUTE_FORCE)[0].to_dict()
    assert d == {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    }
