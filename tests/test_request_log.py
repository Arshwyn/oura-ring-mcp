from starlette.testclient import TestClient


def test_request_path_is_escaped_and_capped_in_log(main_module, capsys):
    with TestClient(main_module.app) as c:
        c.get("/a%0Aforged%1B" + "x" * 1000)
    lines = [line for line in capsys.readouterr().out.splitlines() if "forged" in line]
    assert len(lines) == 1
    assert " GET '/a\\nforged\\x1bxxx" in lines[0]
    assert lines[0].endswith("...'")
    assert len(lines[0]) < 300
