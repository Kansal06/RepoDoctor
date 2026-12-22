"""XML bombs. The limits are shrunk, and nothing here is ever expanded."""

import time

import pytest

from repodoctor import limits
from repodoctor.safety import SUSPICIOUS, THREAT, Blob, Budget, Log
from repodoctor.safety.xml_entities import inspect

MB = limits.MB


def look(data, path="data.xml") -> Log:
    log = Log()
    inspect(Blob(path, data.encode() if isinstance(data, str) else data), log, Budget(0), lambda b: None)
    return log


def rules(log: Log) -> list[tuple]:
    assert all(h.control == "xml" and h.path for h in log.hits)
    return [(h.kind, h.rule, h.strong) for h in log.hits]


def nested(levels: int, times: int = 10) -> str:
    lines = ['<!ENTITY e0 "0123456789">']
    lines += [f'<!ENTITY e{i} "{f"&e{i - 1};" * times}">' for i in range(1, levels + 1)]
    return "\n".join(lines)


def doc(declarations: str, body: str = "<a/>", start: str = '<?xml version="1.0"?>\n') -> str:
    return f"{start}<!DOCTYPE a [{declarations}]>{body}"


@pytest.fixture(autouse=True)
def small(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", MB)


USED = "<a>&e6;</a>"
BOMB = [(THREAT, "entity-expansion", False)]
CAN_EXPAND = [(SUSPICIOUS, "entity-expansion", True)]
CIRCLE = [(SUSPICIOUS, "recursive-entity", False)]
EXTERNAL = [(SUSPICIOUS, "external-entity", True)]


def test_nested_entities_are_calculated_exactly():
    log = look(doc(nested(6), USED))
    assert rules(log) == BOMB
    assert log.hits[0].details["expanded"] == 10_000_000
    assert log.checked["xml"] == 1 and not log.gaps
    assert rules(look(doc(nested(4), "<a>&e4;</a>"))) == []  # 100 KB


def test_ratio_rule_applies_below_the_limit_only_above_10_mb(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", 500 * MB)
    assert rules(look(doc(nested(6), USED))) == []  # 9.5 MB
    assert rules(look(doc(nested(7), "<a>&e7;</a>"))) == BOMB  # 95 MB
    monkeypatch.setattr(limits, "SAFETY_BOMB_RATIO", 1_000_000)
    assert rules(look(doc(nested(7), "<a>&e7;</a>"))) == []


def test_deep_chain_is_fast_and_its_numbers_stay_bounded():
    began = time.perf_counter()
    log = look(doc(nested(20_000, 3), "<a>&e20000;</a>"))
    assert rules(log) == BOMB
    assert "more than" in log.hits[0].message
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize("path, data", [
    ("logo.svg", doc(nested(6), USED).encode()),
    ("notes.txt", doc(nested(6), USED).encode()),
    ("notes.txt", doc(nested(6), USED, start="").encode()),
    ("a.xml", b"\xef\xbb\xbf" + doc(nested(6), USED).encode()),
    ("a.xml", b"\n\n " + doc(nested(6), USED).encode()),
    ("a.xml", doc(nested(6), USED, start="").encode("utf-16")),
    ("a.bin", b"\xfe\xff" + doc(nested(6), USED, start="").encode("utf-16-be")),
    ("a.xml", doc(nested(6), USED, start='<?xml version="1.0" encoding="utf-16"?>').encode()),  # wrongly declared
    ("a.xml", doc(nested(6), USED, start='<?xml version="1.0" encoding="shift_jis"?>').encode()),
    ("a.xml", doc(nested(6), USED, start='<?xml version="1.0" encoding="no-such"?>').encode()),
])
def test_bomb_is_found_in_every_disguise(path, data):
    assert rules(look(data, path)) == BOMB


def test_unread_external_file_does_not_hide_later_declarations():
    assert rules(look(doc('<!ENTITY % x SYSTEM "x.ent"> %x; ' + nested(6), USED))) == BOMB
    assert rules(look(doc(nested(6), USED).replace("DOCTYPE a", 'DOCTYPE a SYSTEM "a.dtd"'))) == BOMB


def test_declarations_inside_a_parameter_entity_are_read():
    hidden = "<!ENTITY % p '" + nested(6).replace("&", "&#38;") + "'> %p;"
    assert rules(look(doc(hidden, USED))) == BOMB


def test_expansion_before_badly_formed_xml_is_still_found():
    log = look(doc(nested(6) + "<!BROKEN", USED))
    assert rules(log) == CAN_EXPAND
    assert log.gaps["xml"]["count"] == 1 and not log.checked["xml"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_one_large_entity_used_often(encoding):
    text = doc(f'<!ENTITY big "{"x" * 20_000}">', "<a>" + "&big;" * 100 + "</a>", start="")
    log = look(text.encode(encoding))
    assert rules(log) == BOMB
    assert log.hits[0].details["expanded"] == 2_000_000


def test_references_that_are_not_expanded_do_not_count():
    entity = f'<!ENTITY big "{"x" * 20_000}">'
    refs = "&big;" * 100
    assert rules(look(doc(entity, f"<a><!--{refs}--><![CDATA[{refs}]]>&big;</a>"))) == []
    assert rules(look(doc(entity, f"<a><!--{refs}--></a>" + refs))) == BOMB


def test_unclosed_comments_are_not_searched_again_and_again():
    began = time.perf_counter()
    look(doc(f'<!ENTITY big "{"x" * 20_000}">', "<!--" * 500_000))
    assert time.perf_counter() - began < 2


@pytest.mark.parametrize("declarations", [
    '<!ENTITY a "&b;"><!ENTITY b "&c;"><!ENTITY c "x&a;">',
    '<!ENTITY a "&a;">',
    '<!ENTITY a "&#38;a;">',
])
def test_circle(declarations):
    assert rules(look(doc(declarations))) == CIRCLE


def test_circle_is_described_truthfully():
    log = look('<!DOCTYPE r [<!ENTITY nbsp "&nbsp;">]><r/>')
    assert rules(log) == CIRCLE
    assert "never ends" not in log.hits[0].message and "refuse" in log.hits[0].message


@pytest.mark.parametrize("body", [
    "<a/>", "<a>&e0;</a>", "<a><!-- &e6; --><![CDATA[&e6;]]><?note &e6;?></a>", "\n<a b='&e1;'><c>\u00e9 &amp;</c></a>\n",
])
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_entities_that_are_never_used_do_not_count(body, encoding):
    log = look(doc(nested(6), body, start="").encode(encoding))
    assert rules(log) == [] and not log.gaps
    assert log.checked["xml"] == 1


@pytest.mark.parametrize("body", ["<a b='&e6;'/>", "<a><b/>&e6;", "<a>&outer;</a>", "<a><?note?>&e6;</a>"])
def test_used_entities_stay_a_threat(body):
    assert rules(look(doc(nested(6) + '<!ENTITY outer "&e6;">', body))) == BOMB


def test_name_in_the_declared_encoding_is_recognised():
    text = nested(6) + '<!ENTITY \u0436 "&e6;">'
    data = doc(text, "<a>&\u0436;</a>", start='<?xml version="1.0" encoding="windows-1251"?>').encode("cp1251")
    assert rules(look(data)) == BOMB


@pytest.mark.parametrize("data", [
    doc(nested(6), "<a><b>"),
    doc(nested(6), "<a><!-- "),
    doc(nested(6), ""),
    doc(nested(6), "<a>\u00e9</a>").encode("latin-1"),
    doc(nested(6)).replace("DOCTYPE a", 'DOCTYPE a SYSTEM "a.dtd"'),
    doc('<!ENTITY % x SYSTEM "x.ent"> %x; ' + nested(6)),
    doc('<!ENTITY chapter SYSTEM "chapter.xml">' + nested(6), "<a>&chapter;</a>"),
])
def test_unclear_use_is_suspicious_and_not_a_pass(data):
    log = look(data)
    assert rules(log) == CAN_EXPAND
    assert "cannot tell" in log.hits[0].message


def test_parameter_entities_that_grow_in_a_dtd_are_suspicious(monkeypatch):
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", 500 * MB)
    text = nested(7).replace("0123456789", "x") + '<!ATTLIST a b CDATA "&e7;">'
    assert rules(look(text, "a.dtd")) == CAN_EXPAND


def test_entities_shared_by_two_others_are_no_circle():
    assert rules(look(doc('<!ENTITY a "&b;&c;"><!ENTITY b "&c;"><!ENTITY c "x">'))) == []


@pytest.mark.parametrize("address", [
    "file:///etc/hostname", "FILE:///c:/x", "/etc/hostname", r"\\server\share", "//server/share", "C:/x",
    "http://example.invalid/x", "http://w3.org.example.invalid/x", "http://w3.org@example.invalid/", "http://[bad",
    "file://www.w3.org/x",
])
@pytest.mark.parametrize("percent", ["", "% "])
def test_external_entity(address, percent):
    log = look(doc(f'<!ENTITY {percent}x SYSTEM "{address}">'))
    assert rules(log) == EXTERNAL
    assert address not in log.hits[0].message
    assert rules(look(doc(f'<!ENTITY {percent}x PUBLIC "-//X//EN" "{address}">'))) == EXTERNAL


@pytest.mark.parametrize("data", [
    "<project/>",
    "",
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd"><html/>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist/>',
    doc('<!ENTITY ns_svg "http://www.w3.org/2000/svg"><!ENTITY ns_xlink "http://www.w3.org/1999/xlink">',
        '<svg xmlns="&ns_svg;"/>'),
    doc('<!ENTITY chapter1 SYSTEM "chapter1.xml"><!ENTITY % v SYSTEM "sub/version.ent"> %v;'),
    doc('<!ENTITY % l PUBLIC "-//W3C//ENTITIES Latin 1 for XHTML//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml-lat1.ent"> %l;'),
    doc('<!ENTITY RFC2119 SYSTEM "https://xml2rfc.ietf.org/public/rfc/bibxml/reference.RFC.2119.xml">'),
    doc('<!NOTATION gif SYSTEM "gif"><!ENTITY logo SYSTEM "http://example.invalid/a.gif" NDATA gif>'),
    "<a><![CDATA[<!ENTITY x SYSTEM 'file:///x'>]]></a>",
    "{% if x %}<a/>{% endif %}",  # a template: badly formed, but it declares nothing
])
def test_ordinary_xml_is_checked_and_not_reported(data):
    log = look(data)
    assert rules(log) == [] and not log.gaps
    assert log.checked["xml"] == 1


@pytest.mark.parametrize("path, data", [
    ("index.html", "<!DOCTYPE html><p>&nbsp;<br>"),
    ("App.vue", "<template><p>{{ x }}</p></template>"),
    ("guide.html", "<!DOCTYPE html [ <!ENTITY oops"),
    ("page.erb", "<%= x %><!ENTITY a 'b'>"),
    ("readme.md", "Write <!ENTITY a 'b'> first."),
])
def test_files_that_only_look_like_xml_are_left_alone(path, data):
    log = look(data, path)
    assert not log.hits and not log.gaps and not log.checked


@pytest.mark.parametrize("data", [
    '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "1"',
    '<?xml version="1.0" encoding="UTF-7"?>+ADwAIQ-ENTITY',
    doc(nested(6)).encode("utf-32"),
    b"\x4c\x6f\xa7\x94\x93",
    doc('<!ENTITY % x SYSTEM "x.ent"> %x; %unknown; ' + nested(6)),
])
def test_unreadable_xml_is_a_gap_and_not_a_pass(data):
    log = look(data)
    assert not log.hits and not log.checked
    assert log.gaps["xml"]["count"] == 1


def test_expansion_that_only_the_parser_sees_is_reported(monkeypatch):
    # Parameter entities and attribute defaults are expanded by expat, up to its own limit of 8 MB.
    default = nested(7).replace("0123456789", "x") + '<!ATTLIST a b CDATA "&e7;">'
    monkeypatch.setattr(limits, "SAFETY_MAX_UNPACKED", 500 * MB)
    log = look(doc(default))
    assert rules(log) == BOMB
    assert "expanded" not in log.hits[0].details


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_attribute_default_that_many_elements_repeat(encoding):
    declarations = nested(4) + '<!ATTLIST b c CDATA "&e4;" d CDATA "&e1;">'  # 100,100 characters
    log = look(doc(declarations, "<a>" + "<b/>" * 20 + "</a>", start="").encode(encoding))
    assert rules(log) == BOMB
    assert log.hits[0].details["expanded"] == 2_002_000
    assert rules(look(doc(declarations, "<a>" + "<b/>" * 5 + "<bb/>" * 50 + "</a>"))) == []


def test_attribute_default_without_any_entity():
    text = doc(f'<!ATTLIST b c CDATA "{"x" * 20_000}">', "<a>" + "<b/>" * 100 + "</a>", start="")
    assert rules(look(text)) == rules(look(text.encode("utf-16"))) == BOMB


def test_attribute_default_repeated_inside_an_entity():
    elements = f'<!ENTITY many "{"<b/>" * 20}">'
    assert rules(look(doc(nested(4) + '<!ATTLIST b c CDATA "&e4;">' + elements, "<a>&many;</a>"))) == BOMB


@pytest.mark.parametrize("path, address, expected", [
    ("a.xml", "../../../../etc/passwd", EXTERNAL),
    ("docs/en/a.xml", "../../../x", EXTERNAL),
    ("docs/a.xml", "x/../../../y", EXTERNAL),
    ("docs/a.xml", "..%2f..%2Fx", EXTERNAL),
    ("docs/a.xml", "..\\..\\x", EXTERNAL),
    ("docs/en/a.xml", "../../common/version.ent", []),
    ("a.xml", "..version.ent", []),
])
def test_relative_address_that_leaves_the_repository(path, address, expected):
    assert rules(look(doc(f'<!ENTITY x SYSTEM "{address}">'), path)) == expected


@pytest.mark.parametrize("path", ["a.dtd", "a.ent", "a.txt"])
def test_bomb_in_a_separate_dtd(path):
    log = look(nested(6), path)
    assert rules(log) == CAN_EXPAND
    assert "can expand to 10 MB when a document uses them" in log.hits[0].message
    assert rules(look(nested(6).encode("utf-16"), path)) == CAN_EXPAND
    assert rules(look('<!ENTITY % u SYSTEM "u"> %u; %unknown; <!ELEMENT a ANY>' + nested(6), "a.dtd")) == CAN_EXPAND
    assert rules(look('<!ENTITY x SYSTEM "file:///x">', path)) == EXTERNAL


@pytest.mark.parametrize("data", [
    '<?xml version="1.0" encoding="UTF-8"?>\n<!-- Latin 1 --><!ENTITY nbsp "&#160;"><!ENTITY lt "&#38;#60;">',
    '<!ENTITY % mod "INCLUDE"><![%mod;[<!ENTITY % c "p | q"><!ELEMENT a (%c;)*>]]><!ENTITY amp "&#38;#38;">',
    '<!ENTITY % iso PUBLIC "ISO 8879:1986//ENTITIES Added Latin 1//EN//XML" "ent/iso-lat1.ent"> %iso;',
    '<!ELEMENT a (b, c)>',
    "HEADER    a protein",
])
def test_ordinary_dtd_is_checked(data):
    log = look(data, "a.ent")
    assert not log.hits and not log.gaps and log.checked["xml"] == 1


@pytest.mark.parametrize("data", [
    '<!ENTITY nbsp   CDATA "&#160;" -- no-break space -->',
    '<!ENTITY % v "x" -- usage -->',
    '<!ENTITY % v "x"><!ELEMENT BR - O EMPTY>',
])
def test_html_4_files_are_sgml_and_not_xml(data):
    log = look(data, "HTMLlat1.ent")
    assert not log.hits and not log.gaps and not log.checked


def test_badly_formed_dtd_is_a_gap():
    log = look('<!-- <!ENTITY x CDATA "SGML"> --><!ELEMENT a (<!ENTITY y "z">', "a.dtd")
    assert not log.hits and not log.checked and log.gaps["xml"]["count"] == 1


@pytest.mark.parametrize("codec", ["utf-32-le", "utf-32-be", "utf-32", "cp037"])
def test_unreadable_encoding_under_another_name_is_a_gap(codec):
    assert look(doc(nested(1)).replace("[", "(").encode(codec), "a.dat").gaps["xml"]["count"] == 1
