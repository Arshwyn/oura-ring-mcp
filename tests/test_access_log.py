import logging
import logging.config

import pytest
from uvicorn.config import LOGGING_CONFIG


@pytest.mark.parametrize("name", ["uvicorn.access", "uvicorn.error"])
def test_server_log_lines_carry_no_query_string(main_module, name):
    logging.config.dictConfig(LOGGING_CONFIG)  # what uvicorn does at startup
    logger = logging.getLogger(name)
    seen = []

    class Capture(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())

    handler = Capture()
    level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        logger.info(
            '%s - "%s %s HTTP/%s" %d',
            "192.0.2.1:1", "GET", "/auth/callback?code=abc&state=def", "1.1", 200,
        )
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)
    assert seen == ['192.0.2.1:1 - "GET /auth/callback HTTP/1.1" 200']
