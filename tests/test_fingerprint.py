from hashlib import sha256

from repodoctor.fingerprint import assign, context


def test_whitespace_and_line_shifts():
    original = context(["before", "", "x = 1", "\t", "after"], 3, 3)
    shifted = context(["added", " before ", "\tx  =\t1", " after", "added"], 3, 3)
    assert original == shifted == "before x = 1 after"
    assert assign([("R", "x", original)]) == assign([("R", "x", shifted)])
    assert context(["different", "x = 1", "after"], 2, 2) != original


def test_neighbours_surround_the_full_range():
    hidden = "[line withheld: possible secret]"
    lines = ["a", " ", "1", hidden, "3", "4", "5", "6", "7", "", "b", "c"]
    assert context(lines, 3, 9) == f"a 1 {hidden} 3 4 5 b"


def test_out_of_range():
    assert context([], 1, 1) == ""
    assert context(["a", "b"], -5, 500) == "a b"
    assert context(["a", "b"], 3, 4) == ""
    assert context(["a", "b"], 2, 1) == ""
    assert context(["a", "b"], -3, 0) == ""


def test_canonical_bytes_and_occurrences():
    item = ("R", None, 'é "x"')
    items = [item, ("S", None, item[2]), ("R", "x", item[2]), item, ("R", None, "x")]
    result = assign(items)
    assert result[0] == sha256(r'["fp1","R",null,"é \"x\"",0]'.encode()).hexdigest()
    assert result[3] == sha256(r'["fp1","R",null,"é \"x\"",1]'.encode()).hexdigest()
    assert len(set(result)) == len(items)
    assert assign(items) == result
    assert assign([]) == []


def test_surrogate_does_not_collide_with_literal_escape():
    raw = context(["\ud800"], 1, 1)
    first, second = assign([("R", "a", raw), ("R", "a", r"\ud800")])
    assert first == sha256(br'["fp1","R","a","\ud800",0]').hexdigest()
    assert first != second
