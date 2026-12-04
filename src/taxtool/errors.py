class TaxError(Exception):
    """An error the application reports to the owner. The message names
    the file, entry or directory concerned and what was expected."""
