"""What recipes use from CTF: wordlists, words from the challenge, and flags in output."""

from collections.abc import Iterator

from athena.core.findings import Finding
from athena.core.sanitize import sanitize
from athena.domains.ctf import context_words, wordlists
from athena.domains.ctf.flags import find_flags, is_known_flag

# More flag-shaped strings than this from one run, without a known prefix, are summarised.
MAX_LOOSE_FLAGS = 5


def fill(body: str, inside_sandbox: bool) -> tuple[str, list[str]]:
    return wordlists.fill(body, inside_sandbox=inside_sandbox)


def words_for(file) -> list[str]:
    return context_words.words_for(file)


def words_file(file) -> bytes:
    return context_words.as_file(file)


def sandbox_binds() -> list[tuple[str, str]]:
    return [(str(wordlists.root()), wordlists.SANDBOX_DIR)]


def wordlist_tip(recipe) -> Finding:
    kinds = recipe.missing_wordlists()
    defaults = [
        entry.name for entry in wordlists.catalogue() if entry.default and entry.category in kinds
    ]
    get = f"athena wordlists get {' '.join(defaults)}" if defaults else "athena wordlists list"
    folders = ", ".join(str(wordlists.root() / kind) for kind in kinds)
    return Finding(
        "",
        "tip",
        recipe.section,
        f"{recipe.title} needs a {' and '.join(kinds)} wordlist",
        f"It didn't run because no {' or '.join(kinds)} wordlist is installed. Download one with "
        f"'{get}', or put your own in {folders}.",
        (get,),
    )


def inspect_output(job, output: str, commands: tuple[str, ...], prefix: str) -> Iterator[Finding]:
    """Flags in what a recipe printed."""
    recipe = job.recipe
    hits = find_flags(output.encode(), prefix, try_xor=False)
    loose = [hit for hit in hits if not is_known_flag(hit.value, prefix)]
    if len(loose) > MAX_LOOSE_FLAGS:
        # Many flag-shaped strings with unknown prefixes means a wordlist or data, not flags.
        hits = [hit for hit in hits if is_known_flag(hit.value, prefix)]
        examples = ", ".join(sanitize(hit.value) for hit in loose[:10])
        yield Finding(
            job.relative,
            "clue",
            "misc",
            f"{len(loose)} flag-like strings",
            f"The '{recipe.title}' recipe found many strings shaped like flags, such as "
            f"{examples}. That usually means a wordlist or data rather than flags. If "
            "you know this competition's prefix, set it to list matching ones.",
            commands,
        )
    for hit in hits:
        yield Finding(
            job.relative,
            "flag",
            "misc",
            sanitize(hit.value),
            f"Found by the '{recipe.title}' recipe, as {hit.how}. Check it before submitting.",
            commands,
        )
