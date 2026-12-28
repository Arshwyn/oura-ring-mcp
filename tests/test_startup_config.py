import importlib.util

import pytest


def load_main(main_module):
    spec = importlib.util.spec_from_file_location("main_config_check", main_module.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)


@pytest.mark.parametrize("value", [None, "", "  "])
def test_startup_names_every_missing_setting(main_module, monkeypatch, value):
    for name in ("CLIENT_SECRET", "MCP_CLIENT_ID"):
        if value is None:
            monkeypatch.delenv(name)
        else:
            monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError) as err:
        load_main(main_module)
    assert str(err.value) == "Missing required environment variables: CLIENT_SECRET, MCP_CLIENT_ID"
