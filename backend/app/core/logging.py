import logging


def configure_logging(level: str = "INFO") -> None:
    """Plain structured-ish logging. Callers must not log secrets, DB URLs,
    request bodies or response bodies."""
    logging.basicConfig(
        level=level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        force=True,
    )
