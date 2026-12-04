"""What `tax check` reports: one finding per thing wrong, naming where it
is and what was expected, so that the owner fixes them all at once."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """`where` is the file and, after a colon, the key inside it; `what`
    says what is wrong in words the owner can act on."""

    where: str
    what: str

    def __str__(self) -> str:
        return f"{self.where}: {self.what}"
