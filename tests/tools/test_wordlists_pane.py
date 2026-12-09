from textual.widgets import DataTable, Static

from athena.core.registry import Discovery
from athena.tools.wordlists import TOOL
from athena.tui.app import AthenaApp


async def test_the_page_lists_athenas_and_your_wordlists():
    from athena.domains.ctf import wordlists

    own = wordlists.root() / "fuzzing" / "my-payloads.txt"
    own.parent.mkdir(parents=True)
    own.write_text("'\n")
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause()
        table = app.query_one("#lists", DataTable)
        names = [table.get_row_at(i)[1].plain for i in range(table.row_count)]
        assert "rockyou" in names and "my-payloads.txt" in names
        assert "10k Most Common" in str(app.query_one("#wordlist-detail", Static).content)
