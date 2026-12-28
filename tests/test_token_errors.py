import pytest


class Resp:
    def __init__(self, body):
        self.body = body
        self.text = "raw"

    def json(self):
        return self.body


@pytest.mark.parametrize("body,summary", [
    ({"error": "invalid_grant", "error_description": "provider detail"}, "error='invalid_grant'"),
    ({"error": "something provider specific"}, "error='<unrecognized>'"),
    ({"error_description": "provider detail"}, "no error fields in body"),
    ({"error": 7}, "no error fields in body"),
])
def test_summary_keeps_only_standard_error_codes(main_module, body, summary):
    assert main_module.summarize_token_error(Resp(body)) == summary
