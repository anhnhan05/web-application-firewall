from src.detection import inspect_text, inspect_body


def test_normal_input():
    assert inspect_text("Hello world") is None


def test_sqli():
    assert inspect_text("UNION SELECT") == "SQLI_001"


def test_xss():
    assert inspect_text("<script>") == "XSS_001"


def test_path_traversal():
    assert inspect_text("../example.txt") == "TRAVERSAL_001"

def test_json_xss():
    body = b'{"content":"<script>"}'
    assert inspect_body(
        body, "application/json"
    ) == "XSS_001"


def test_form_sqli():
    body = b"content=UNION+SELECT"
    assert inspect_body(
        body, "application/x-www-form-urlencoded"
    ) == "SQLI_001"


def test_normal_json():
    body = b'{"content":"Hello world"}'
    assert inspect_body(
        body, "application/json"
    ) is None