import json

import pytest
from mcp.types import CallToolResult, TextContent

from oghidra_workflows.obsidian import (
    NoteCollisionError,
    format_address,
    make_disambiguated_note_filename,
    read_function_note,
    write_function_note,
)


def reply(text="", *, error=False):
    return CallToolResult(content=[TextContent(type="text", text=text)], isError=error)


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize(
    "content,expected",
    [
        ("## Workflow Status\n- Detail: diagnostic\n", ""),
        (
            "## Behavior Analysis\nUseful.\n## Workflow Status\n- Detail: diagnostic\n### Detail\nHidden.\n## Human Notes\nKeep.\n",
            "## Behavior Analysis\nUseful.\n## Human Notes\nKeep.\n",
        ),
        (
            "## Workflow Status\n```\n## Human Notes\nHidden.\n```\n# Next\nKeep.\n",
            "# Next\nKeep.\n",
        ),
        (
            "```markdown\n## Workflow Status\nExample.\n```\n## Human Notes\nKeep.\n",
            "```markdown\n## Workflow Status\nExample.\n```\n## Human Notes\nKeep.\n",
        ),
        (
            "## Workflow Status\nHidden.\n## Human Notes\nKeep.\n## Workflow Status\nHidden again.\n",
            "## Human Notes\nKeep.\n",
        ),
        ("## Human Notes\nUnchanged.\n", "## Human Notes\nUnchanged.\n"),
    ],
)
def test_analysis_note_content_excludes_only_status_sections(
    newline, content, expected
):
    from oghidra_workflows.obsidian import analysis_note_content

    assert analysis_note_content(content.replace("\n", newline)) == expected.replace(
        "\n", newline
    )


@pytest.mark.parametrize("bulk", [False, True])
async def test_model_context_filters_status_before_truncation(monkeypatch, bulk):
    from types import SimpleNamespace

    from test_bulk_workflow import CATALOG as BULK_CATALOG
    from test_bulk_workflow import PROPOSAL, symbol
    from test_bulk_workflow import Session as BulkSession
    from test_workflow import CATALOG, Session

    from oghidra_workflows import obsidian, workflow

    note = "## Workflow Status\n" + "diagnostic\n" * 300
    note += "## Behavior Analysis\nUseful prior analysis.\n## Human Notes\nKeep annotation.\n"
    seen = []

    async def read_note(*args):
        return note, "functions/FUN_1.md"

    class Program:
        async def acall(self, **kwargs):
            seen.append(kwargs["existing_analysis"])
            return SimpleNamespace(proposal=PROPOSAL)

    monkeypatch.setattr(obsidian, "read_function_note", read_note)
    if bulk:
        await workflow.rename_all(
            BulkSession([symbol("00000001", "FUN_1")]),
            BULK_CATALOG,
            Program(),
            obsidian_session=object(),
            vault_path="/vault",
        )
    else:
        await workflow.rename_current(
            Session(), CATALOG, Program(), False, object(), "/vault"
        )
    assert len(seen) == 1
    assert "Useful prior analysis." in seen[0] and "Keep annotation." in seen[0]
    assert "diagnostic" not in seen[0] and "Workflow Status" not in seen[0]


def test_workflow_status_preserves_analysis_and_replaces_previous_attempt():
    from oghidra_workflows.obsidian import update_workflow_status

    original = (
        '---\nbinary_name: "/app.exe"\naddress: "0x1"\n---\n'
        "## Behavior Analysis\nPrior analysis stays.\n"
        "## Human Notes\nMy annotation stays.\n"
    )
    failed = update_workflow_status(
        original, "request-one", "failed", "failed", "analysis", "Model failed"
    )
    success = update_workflow_status(
        failed, "request-two", "complete", "renamed", "", ""
    )
    assert "Prior analysis stays." in success and "My annotation stays." in success
    assert success.count("## Workflow Status") == 1
    assert "request-two" in success and "request-one" not in success
    assert "Model failed" not in success


class StatusVault:
    def __init__(self, notes=None):
        self.notes = notes or {}
        self.calls = []

    async def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        if name == "vault_read":
            content = self.notes.get(arguments["path"])
            if content is None:
                return reply("file not found", error=True)
            return CallToolResult(content=[], structuredContent={"content": content})
        if name == "search_simple":
            return reply(
                json.dumps(
                    [
                        {"filename": path}
                        for path, content in self.notes.items()
                        if arguments["query"] in content
                    ]
                )
            )
        if name == "vault_write":
            self.notes[arguments["path"]] = arguments["content"]
            return reply("ok")
        raise AssertionError(name)


async def test_failed_analysis_writes_status_without_model_confidence_or_rename(
    monkeypatch,
):
    from test_bulk_workflow import CATALOG, Session, symbol

    from oghidra_workflows import workflow

    class Program:
        async def acall(self, **kwargs):
            raise RuntimeError("fixture analysis failed")

    async def confidence(*args, **kwargs):
        pytest.fail("failed analysis must not request confidence")

    monkeypatch.setattr(workflow, "calculate_confidence", confidence)
    vault = StatusVault()
    session = Session([symbol("00000001", "FUN_1")])
    result = await workflow.rename_all(
        session,
        CATALOG,
        Program(),
        apply=True,
        obsidian_session=vault,
        vault_path="/vault",
    )
    item = result.items[0]
    assert item.status == "failed" and item.proposal is None
    assert item.note_status == "written"
    content = vault.notes["functions/FUN_1.md"]
    assert 'binary_name: "/app.exe"' in content
    assert "Analysis state: failed" in content and "Rename outcome: failed" in content
    assert 'Interrupted phase: "analysis"' in content
    assert "confidence" not in content and "Behavior Analysis" not in content
    assert not any(name == "rename_function" for name, _ in session.calls)


async def test_status_update_keeps_old_analysis_and_note_path():
    from oghidra_workflows.obsidian import write_workflow_status_note

    existing = '---\nbinary_name: "/app.exe"\naddress: "0x1"\ncurrent_name: "priorVerifiedName"\n---\n## Behavior Analysis\nPrior analysis.\n## Human Notes\nKeep.\n'
    vault = StatusVault({"functions/priorVerifiedName.md": existing})
    await write_workflow_status_note(
        vault,
        "/vault",
        "/app.exe",
        "00000001",
        "FUN_1",
        "attempt",
        "failed",
        "failed",
        "analysis",
        "failed",
    )
    assert list(vault.notes) == ["functions/priorVerifiedName.md"]
    updated = vault.notes["functions/priorVerifiedName.md"]
    assert existing.rstrip() in updated
    assert "Analysis state: failed" in updated


@pytest.mark.parametrize("both_occupied", [False, True])
async def test_status_note_collision_never_overwrites_another_function(both_occupied):
    from oghidra_workflows.obsidian import write_workflow_status_note

    foreign = '---\nbinary_name: "/other.exe"\naddress: "0x2"\n---\nForeign notes.\n'
    alternate = "functions/" + make_disambiguated_note_filename(
        "FUN_1", "/app.exe", "1"
    )
    notes = {"functions/FUN_1.md": foreign}
    if both_occupied:
        notes[alternate] = foreign
    vault = StatusVault(notes.copy())
    if both_occupied:
        with pytest.raises(NoteCollisionError):
            await write_workflow_status_note(
                vault,
                "/vault",
                "/app.exe",
                "1",
                "FUN_1",
                "attempt",
                "failed",
                "failed",
                "analysis",
                "failed",
            )
        assert vault.notes == notes
    else:
        await write_workflow_status_note(
            vault,
            "/vault",
            "/app.exe",
            "1",
            "FUN_1",
            "attempt",
            "failed",
            "failed",
            "analysis",
            "failed",
        )
        assert "Workflow Status" in vault.notes[alternate]
        assert vault.notes["functions/FUN_1.md"] == foreign


async def test_failed_single_analysis_also_writes_identity_status():
    from test_workflow import CATALOG, Session

    from oghidra_workflows.workflow import rename_current

    class Program:
        async def acall(self, **kwargs):
            raise RuntimeError("fixture analysis failed")

    vault = StatusVault()
    with pytest.raises(RuntimeError, match="fixture analysis failed"):
        await rename_current(
            Session(), CATALOG, Program(), obsidian_session=vault, vault_path="/vault"
        )
    assert "Analysis state: failed" in vault.notes["functions/FUN_00401000.md"]


async def test_existing_note_is_moved_and_updated_with_human_notes():
    calls = []

    class Session:
        async def call_tool(self, name, arguments):
            calls.append((name, arguments))
            if name == "vault_read":
                return reply("file not found", error=True)
            return reply("ok")

    existing = (
        '---\nbinary_name: "/app.exe"\naddress: "0x1"\n---\n'
        "## Human Notes\nKeep this observation: \\g<0>.\n"
    )
    await write_function_note(
        Session(),
        "/vault",
        "/app.exe",
        "00000001",
        "FUN_1",
        "incrementOne",
        "new analysis\n---\n*Last analyzed: now*\n",
        "functions/FUN_1.md",
        existing,
    )

    assert [name for name, _ in calls] == ["vault_read", "vault_move", "vault_write"]
    assert calls[1][1]["allowOverwrite"] is False
    assert calls[2][1]["path"] == "functions/incrementOne.md"
    assert "Keep this observation: \\g<0>." in calls[2][1]["content"]


async def test_note_write_error_is_reported_to_workflow():
    class Session:
        async def call_tool(self, name, arguments):
            if name == "vault_read":
                return reply("file not found", error=True)
            if name == "vault_write":
                return reply("permission denied", error=True)
            return reply("ok")

    with pytest.raises(RuntimeError, match="stub write failed"):
        await write_function_note(
            Session(),
            "/vault",
            "/app.exe",
            "00000001",
            "FUN_1",
            "incrementOne",
            "analysis",
        )


async def test_note_read_permission_error_is_not_treated_as_missing():
    class Session:
        async def call_tool(self, name, arguments):
            return reply("permission denied", error=True)

    with pytest.raises(RuntimeError, match="note read failed"):
        await read_function_note(Session(), "/vault", "/app.exe", "FUN_1", "00000001")


async def test_same_name_functions_get_distinct_notes_and_can_be_read_back():
    class VaultSession:
        def __init__(self):
            self.notes = {}

        async def call_tool(self, name, arguments):
            if name == "vault_read":
                content = self.notes.get(arguments["path"])
                if content is None:
                    return reply("file not found", error=True)
                return CallToolResult(
                    content=[], structuredContent={"content": content}
                )
            if name == "search_simple":
                matches = [
                    {"filename": path}
                    for path, content in self.notes.items()
                    if arguments["query"] in content
                ]
                return reply(json.dumps(matches))
            if name == "vault_write":
                self.notes[arguments["path"]] = arguments["content"]
                return reply("ok")
            if name == "vault_move":
                source, destination = arguments["path"], arguments["destination"]
                if destination in self.notes or source not in self.notes:
                    return reply("path conflict", error=True)
                self.notes[destination] = self.notes.pop(source)
                return reply("ok")
            raise AssertionError(name)

    def note(program, address):
        return (
            f'---\nbinary_name: "{program}"\n'
            f'address: "{format_address(address)}"\n---\n'
        )

    session = VaultSession()
    cases = [
        ("/app.exe", "00000001", "FUN_1"),
        ("/app.exe", "00000002", "FUN_2"),
        ("/other.exe", "00000002", "FUN_2"),
    ]
    for program, address, old_name in cases:
        await write_function_note(
            session,
            "/vault",
            program,
            address,
            old_name,
            "sharedName",
            note(program, address),
        )

    assert len(session.notes) == 3
    assert "functions/sharedName.md" in session.notes
    for program, address, _ in cases:
        content, path = await read_function_note(
            session, "/vault", program, "sharedName", address
        )
        assert content == session.notes[path]
        assert path.startswith("functions/sharedName")

    content, path = await read_function_note(
        session, "/vault", "/app.exe", "sharedName", "00000002"
    )
    session.notes[path] += "\n## Human Notes\nKeep the second function distinct.\n"
    await write_function_note(
        session,
        "/vault",
        "/app.exe",
        "00000002",
        "FUN_2",
        "sharedName",
        note("/app.exe", "00000002") + "updated analysis\n---\n*Last analyzed: now*\n",
        path,
        session.notes[path],
    )
    assert "Keep the second function distinct." in session.notes[path]
    assert len(session.notes) == 3


async def test_existing_note_moves_to_distinct_name_without_losing_human_notes():
    program, address = "/app.exe", "00000002"
    old_path = "functions/FUN_2.md"
    new_path = "functions/" + make_disambiguated_note_filename(
        "sharedName", program, address
    )
    notes = {
        "functions/sharedName.md": (
            '---\nbinary_name: "/app.exe"\naddress: "0x1"\n---\n'
        ),
        old_path: (
            '---\nbinary_name: "/app.exe"\naddress: "0x2"\n---\n'
            "## Human Notes\nKeep this observation.\n"
        ),
    }

    class Session:
        async def call_tool(self, tool, arguments):
            if tool == "vault_read":
                content = notes.get(arguments["path"])
                if content is None:
                    return reply("file not found", error=True)
                return CallToolResult(
                    content=[], structuredContent={"content": content}
                )
            if tool == "vault_move":
                source, destination = arguments["path"], arguments["destination"]
                assert arguments["allowOverwrite"] is False
                assert destination not in notes
                notes[destination] = notes.pop(source)
                return reply("ok")
            if tool == "vault_write":
                notes[arguments["path"]] = arguments["content"]
                return reply("ok")
            raise AssertionError(tool)

    await write_function_note(
        Session(),
        "/vault",
        program,
        address,
        "FUN_2",
        "sharedName",
        '---\nbinary_name: "/app.exe"\naddress: "0x2"\n---\n'
        "Updated analysis\n---\n*Last analyzed: now*\n",
        old_path,
        notes[old_path],
    )

    assert old_path not in notes
    assert "Keep this observation." in notes[new_path]
    assert "Updated analysis" in notes[new_path]
    assert notes["functions/sharedName.md"].endswith('address: "0x1"\n---\n')


async def test_occupied_disambiguated_path_is_never_overwritten():
    program, address, name = "/app.exe", "00000002", "sharedName"
    other_note = '---\nbinary_name: "/other.exe"\naddress: "0x9"\n---\n'
    paths = {
        "functions/sharedName.md": other_note,
        "functions/"
        + make_disambiguated_note_filename(name, program, address): other_note,
    }

    class Session:
        async def call_tool(self, tool, arguments):
            if tool != "vault_read":
                pytest.fail("occupied note path must not be written")
            return CallToolResult(
                content=[], structuredContent={"content": paths[arguments["path"]]}
            )

    with pytest.raises(NoteCollisionError, match="Destination note"):
        await write_function_note(
            Session(),
            "/vault",
            program,
            address,
            "FUN_2",
            name,
            f'---\nbinary_name: "{program}"\naddress: "0x2"\n---\n',
        )
    assert len(paths) == 2
