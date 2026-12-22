"""Parsing, offline checks and the starter template."""

import json

import pytest
import yaml

from py_authz.control_plane.onboarding import template as template_module
from py_authz.control_plane.onboarding.document import MAX_TEMPLATE_CHARS
from py_authz.control_plane.onboarding.issues import MAX_ISSUES, IssueLog
from py_authz.control_plane.onboarding.template import (
    expand_tuples,
    parse_template,
    render_json,
    render_yaml,
    resolve_ref,
)
from py_authz.modeling.generator import generate_model

from .conftest import FULL, MODELS, Team

HEAD = "version: 1\ntenant: {id: acme}\n"


def issues(text):
    return [(i.code, i.path, i.line) for i in parse_template(text)[1].items]


def test_a_full_template_parses_cleanly():
    template, log = parse_template(FULL)
    assert log.items == []
    assert template.effective_roles(template.users[0]) == {"editor"}
    assert template.relationships[1].condition.context == {"start": 9}


def test_json_is_the_same_document_even_with_tabs_and_a_bom():
    text = "\ufeff" + json.dumps(yaml.safe_load(FULL), indent="\t")
    assert parse_template(text)[0] == parse_template(FULL)[0]


def test_unquoted_scalars_stay_text():
    template, log = parse_template(HEAD + "users: [{username: 0712345677}, {username: no}]")
    assert log.items == []
    assert [u.username for u in template.users] == ["0712345677", "no"]


def test_context_values_keep_their_types_and_nulls():
    template, _ = parse_template(
        HEAD + "checks:\n- {user: 'user:a', relation: r, object: 't:1',"
        " context: {n: 3, f: 1.5, b: true, s: 'x', z: null}}"
    )
    assert template.checks[0].context == {"n": 3, "f": 1.5, "b": True, "s": "x", "z": None}


def test_an_empty_section_means_absent():
    assert parse_template(HEAD + "users:\ngroups: ~\n")[1].items == []


def test_unicode_escapes():
    text = '{"version":"1","tenant":{"id":"a"},"roles":[{"name":"r","description":"%s"}]}'
    assert parse_template(text % r"\ud83d\ude00")[0].roles[0].description == "😀"
    assert issues(text % r"\ud83d")[0][0] == "syntax"


@pytest.mark.parametrize(
    ("text", "code", "line"),
    [
        ("", "syntax", None),
        ("- a", "syntax", None),
        ("a: [", "syntax", 1),
        ("version: 1\nversion: 1", "duplicate_key", 2),
        ("a: &x 1\nb: *x", "alias", 1),
        ("a:\n  <<: *x", "alias", 2),
        ("[" * 20_000, "too_deep", 1),
        ("a" * (MAX_TEMPLATE_CHARS + 1), "too_large", None),
        ("a: \x00", "syntax", None),
        ("? [a]\n: 1", "schema", None),
    ],
)
def test_unusable_documents_are_refused(text, code, line):
    template, log = parse_template(text)
    found = [i for i in log.items if i.code == code]
    assert template is None and found
    if line is not None:
        assert found[0].line == line


@pytest.mark.parametrize(
    ("section", "path", "message"),
    [
        ("users: [{username: a, password: x}]", "users[0].password", "must not contain cred"),
        ("users: [{username: a, phone: x}]", "users[0].phone", "Unknown field 'phone'"),
        ("users: [{email: a@b.io}]", "users[0].username", "'username' is required"),
        ("users: [{username: a, email: nope}]", "users[0].email", "Not a valid email"),
        ("users: [{username: 'a:b'}]", "users[0].username", "Usernames can't"),
        ("groups: [{name: a/b}]", "groups[0].name", "characters that aren't allowed"),
        ("operators: [{subject: a, role: king}]", "operators[0].role", "Input should be"),
        (
            "relationships: [{user: 'user:a', relation: r, object: 'doc:*'}]",
            "relationships[0].object",
            "Must look like 'type:id'",
        ),
    ],
)
def test_schema_errors_name_the_field(section, path, message):
    template, log = parse_template(HEAD + section)
    assert template is not None and log.has_errors  # so later checks can still run
    assert [(i.path, i.line) for i in log.items] == [(path, 3)]
    assert message in log.items[0].message


def test_duplicates_are_reported_where_they_repeat():
    text = HEAD + (
        "users:\n"
        "- {username: jane, email: j@a.io, id: x1, groups: [g, g]}\n"
        "- {username: JANE, email: J@A.io, id: x1, roles: [r, r]}\n"
        "groups: [{name: g, roles: [r, r]}, {name: G}]\n"
        "roles: [{name: r}, {name: R}]\n"
        "operators: [{subject: jane, role: admin}, {subject: jane, role: viewer}]\n"
    )
    found = {path for code, path, _ in issues(text) if code == "duplicate"}
    assert found == {
        "users[1].username",
        "users[1].email",
        "users[1].id",
        "users[0].groups[1]",
        "users[1].roles[1]",
        "groups[0].roles[1]",
        "groups[1].name",
        "roles[1].name",
        "operators[1].subject",
    }


def test_unknown_references_and_reserved_usernames():
    text = HEAD + (
        "users: [{username: service-account-x, groups: [nope], roles: [nope]}]\n"
        "groups: [{name: g, roles: [nope]}]\n"
    )
    assert sorted(issues(text)) == [
        ("reserved", "users[0].username", 3),
        ("unknown_reference", "groups[0].roles[0]", 4),
        ("unknown_reference", "users[0].groups[0]", 3),
        ("unknown_reference", "users[0].roles[0]", 3),
    ]


def test_every_kind_of_problem_is_reported_at_once():
    text = HEAD + (
        "colour: red\n"
        "users:\n"
        "- {username: a, email: nope, groups: [typo]}\n"
        "- {username: A, groups: 5, roles: [~, r]}\n"
        "- 7\n"
        "groups: {name: g}\n"
    )
    template, _ = parse_template(text)
    assert template.users == [] and template.groups == []
    assert {(code, path) for code, path, _ in issues(text)} == {
        ("schema", "colour"),
        ("schema", "users[0].email"),
        ("unknown_reference", "users[0].groups[0]"),
        ("duplicate", "users[1].username"),
        ("schema", "users[1].groups"),
        ("schema", "users[1].roles[0]"),
        ("unknown_reference", "users[1].roles[1]"),
        ("schema", "users[2]"),
        ("schema", "groups"),
    }


def test_later_problems_keep_their_place_after_a_malformed_entry():
    text = HEAD + (
        "relationships:\n"
        "- {user: nonsense, relation: r, object: 'doc:1'}\n"
        "- {user: 'user:a', relation: r, object: 'doc:1'}\n"
        "- {user: 'user:a', relation: r, object: 'doc:1'}\n"
    )
    template, log = parse_template(text)
    expand_tuples(template, log)
    assert [(i.path, i.line) for i in log.items] == [
        ("relationships[0].user", 4),
        ("relationships[2]", 6),
    ]
    assert "Same relationship as relationships[1]" in log.items[1].message


def test_expansion_covers_bindings_role_holders_and_relationships():
    template, log = parse_template(FULL)
    keys = {t.key({"jane": "J"}) for t in expand_tuples(template, log)}
    assert log.items == []
    assert keys == {
        ("user:J", "member", "team:eng"),
        ("user:J", "editor", "doc:plan"),
        ("user:bob", "viewer", "doc:plan"),
        ("team:eng#member", "editor", "doc:wiki"),
        ("user:bob", "viewer", "doc:wiki"),
    }


def test_a_bound_role_grants_its_userset():
    template, log = parse_template(
        HEAD + "users: [{username: a, roles: [r]}]\n"
        "roles: [{name: r, openfga: {object: 'team:r', relation: member},"
        " permissions: [{relation: editor, object: 'doc:1'}]}]"
    )
    assert {t.key({}) for t in expand_tuples(template, log)} == {
        ("user:a", "member", "team:r"),
        ("team:r#member", "editor", "doc:1"),
    }


def test_repeated_relationships_warn_and_conflicting_conditions_fail():
    rel = "{user: 'user:%s', relation: viewer, object: 'doc:1'%s}"
    text = (
        HEAD
        + "relationships:\n"
        + "\n".join(
            "- " + rel % args for args in [("a", ""), ("A", ""), ("a", ", condition: {name: c}")]
        )
    )
    template, log = parse_template(text)
    assert len(expand_tuples(template, log)) == 1
    assert [(i.severity, i.path, i.line) for i in log.items] == [
        ("warning", "relationships[1]", 5),
        ("error", "relationships[2]", 6),
    ]


def test_two_roles_granting_the_same_permission_is_not_worth_a_warning():
    perms = "permissions: [{relation: editor, object: 'doc:1'}]"
    template, log = parse_template(
        HEAD + "users: [{username: a, roles: [r, s]}]\n"
        f"roles: [{{name: r, {perms}}}, {{name: s, {perms}}}]"
    )
    assert len(expand_tuples(template, log)) == 1 and log.items == []


def test_expansion_is_bounded(monkeypatch):
    monkeypatch.setattr(template_module, "MAX_TUPLES", 2)
    template, log = parse_template(FULL)
    assert expand_tuples(template, log) == []
    assert [i.code for i in log.items] == ["too_large"]


def test_resolve_ref():
    ids = {"jane": "J"}
    assert resolve_ref("user:Jane", ids) == "user:J"
    assert resolve_ref("user:jane#x", ids) == "user:J#x"
    assert resolve_ref("user:bob", ids) == "user:bob"
    assert resolve_ref("team:jane", ids) == "team:jane"


def test_issues_are_ranked_and_capped():
    log = IssueLog(lines={"a": 5, "b": 2})
    log.warn("w", "w", "b")
    for _ in range(MAX_ISSUES):
        log.error("e", "e", "a[0].x")
    ranked = log.sorted()
    assert len(ranked) == MAX_ISSUES
    assert {(i.code, i.line) for i in ranked} == {("e", 5)}


@pytest.mark.parametrize("render", [render_yaml, render_json])
@pytest.mark.parametrize("models", [MODELS, [Team], []], ids=["full", "one-relation", "empty"])
def test_the_starter_template_is_itself_valid(render, models):
    template, log = parse_template(render(generate_model(models=models)))
    assert log.items == []
    expand_tuples(template, log)
    assert log.items == []


def test_the_yaml_starter_documents_the_model():
    text = render_yaml(generate_model(models=MODELS))
    assert "#   doc:<id>  viewer  <- user, user:*, user with office_hours" in text
    assert "#   condition office_hours(hour, start): hour >= start" in text
    assert "can_read" not in text  # computed, so nobody can be assigned it
    assert "no ResourceModel is registered" in render_yaml(generate_model(models=[]))
