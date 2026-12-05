"""Public smoke tests for KMS key policy evaluation."""

from __future__ import annotations

import pytest

from kmspol import (
    STAGES,
    check_grants,
    check_context,
    check_principals,
    decide,
    normalize_request,
    parse_policy,
    profile,
    run_authorize,
)

APP = "arn:aws:iam::111122223333:role/app"
OTHER = "arn:aws:iam::444455556666:role/app"
FAR = "arn:aws:iam::999999999999:role/far"


def statement(sid, effect="Allow", principal=(APP,), action=("kms:Decrypt",), condition=None):
    item = {
        "sid": sid,
        "effect": effect,
        "principal": {"AWS": list(principal)},
        "action": list(action),
        "resource": "*",
    }
    if condition is not None:
        item["condition"] = condition
    return item


def policy(*statements):
    return {"version": "2012-10-17", "statements": list(statements)}


def request(principal=APP, account="111122223333", action="kms:Decrypt", context=None, via=None):
    return {
        "principal": principal,
        "account": account,
        "action": action,
        "encryption_context": dict(context or {}),
        "via_service": via,
    }


def grant(gid="g-001", grantee=APP, operations=("Decrypt",), context=None, retiring=False):
    return {
        "id": gid,
        "grantee": grantee,
        "operations": list(operations) if operations != "All" else "All",
        "context": context,
        "retiring": retiring,
    }


def test_profile_and_policy_envelope():
    front = profile()
    assert front["version"] == "2012-10-17"
    assert front["stages"] == list(STAGES)
    assert "Decrypt" in front["operations"] and "CreateGrant" in front["operations"]

    parsed = parse_policy(policy(statement("z"), statement("a", action=("kms:*",))))
    assert parsed["state"] == "policy" and parsed["stages"] == ["policy"]
    assert [item["sid"] for item in parsed["statements"]] == ["a", "z"]

    with pytest.raises(ValueError):
        parse_policy(dict(policy(statement("a")), version="2010-05-08"))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("a", effect="Maybe")))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("a", principal=())))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("dup"), statement("dup", action=("kms:Encrypt",))))
    with pytest.raises(ValueError):
        parse_policy(policy(*[statement("s%d" % index) for index in range(7)]))
    broken = statement("a")
    broken["resource"] = "arn:aws:kms:us-east-1:111122223333:key/abcd"
    with pytest.raises(ValueError):
        parse_policy(policy(broken))


def test_principal_matching():
    wildcard = policy(statement("any", principal=("*",)))
    assert run_authorize(wildcard, request(principal=OTHER, account="444455556666"))["decision"] == "Allow"

    account = policy(statement("acct", principal=("111122223333",)))
    assert run_authorize(account, request())["decision"] == "Allow"
    assert run_authorize(account, request(principal=OTHER, account="444455556666"))["decision"] == "Deny"

    exact = policy(statement("exact", principal=(APP,)))
    assert run_authorize(exact, request())["decision"] == "Allow"
    assert run_authorize(exact, request(principal=APP + "/suffix"))["decision"] == "Deny"

    role = policy(statement("role", principal=("arn:aws:iam::111122223333:role/*",)))
    assert run_authorize(role, request())["decision"] == "Allow"
    assert run_authorize(role, request(principal=APP + "/suffix"))["decision"] == "Allow"

    with pytest.raises(ValueError):
        normalize_request(request(account="1111"))


def test_action_wildcards_and_case():
    wildcard = policy(statement("all", action=("kms:*",)))
    assert run_authorize(wildcard, request(action="kms:Encrypt"))["decision"] == "Allow"
    assert run_authorize(wildcard, request(action="kms:Decrypt"))["decision"] == "Allow"
    assert run_authorize(wildcard, request(action="kms:CreateGrant"))["decision"] == "Allow"

    exact = policy(statement("case", action=("kms:Decrypt",)))
    assert run_authorize(exact, request(action="kms:decrypt"))["decision"] == "Allow"
    assert run_authorize(exact, request(action="kms:Encrypt"))["decision"] == "Deny"
    assert run_authorize(exact, request(action="kms:Decrypt"))["matched"] == ["case"]


def test_encryption_context_and_service_conditions():
    scoped = policy(
        statement("tenant", condition={"StringEquals": {"kms:EncryptionContext:tenant": "alpha"}})
    )
    assert run_authorize(scoped, request(context={"tenant": "alpha"}))["decision"] == "Allow"
    assert run_authorize(scoped, request(context={"tenant": "Alpha"}))["decision"] == "Deny"
    assert run_authorize(scoped, request(context={"Tenant": "alpha"}))["decision"] == "Deny"
    assert run_authorize(scoped, request())["decision"] == "Deny"

    keys = policy(
        statement("keys", condition={"StringEquals": {"kms:EncryptionContextKeys": "role,tenant"}})
    )
    assert run_authorize(keys, request(context={"tenant": "alpha", "role": "reader"}))["decision"] == "Allow"
    assert run_authorize(keys, request(context={"tenant": "alpha"}))["decision"] == "Deny"

    via = policy(
        statement("via", condition={"StringEquals": {"kms:ViaService": "s3.amazonaws.com"}})
    )
    assert run_authorize(via, request(via="S3.AmazonAWS.com"))["decision"] == "Allow"
    assert run_authorize(via, request(via="ec2.amazonaws.com"))["decision"] == "Deny"
    assert run_authorize(via, request(via=None))["decision"] == "Deny"

    with pytest.raises(ValueError):
        parse_policy(policy(statement("bad", condition={"StringEquals": {"kms:Unknown": "x"}})))


def test_grants_refusals_and_deny_priority():
    far = policy(statement("far", principal=(FAR,)))
    assert run_authorize(far, request(), [grant()])["decision"] == "Allow"
    assert run_authorize(far, request(), [grant()])["grants_used"] == ["g-001"]
    assert run_authorize(far, request(), [grant()])["reason"] == "granted"
    assert run_authorize(far, request(), [grant(operations="All")])["decision"] == "Allow"
    assert run_authorize(far, request(), [grant(retiring=True)])["decision"] == "Deny"

    scoped = grant(context={"tenant": "alpha"})
    assert run_authorize(far, request(context={"tenant": "alpha"}), [scoped])["decision"] == "Allow"
    wrong = request(context={"tenant": "alpha", "role": "reader"})
    assert run_authorize(far, wrong, [scoped])["decision"] == "Deny"

    denied = policy(
        statement("allow", principal=(APP,), action=("kms:Decrypt",)),
        statement("deny", effect="Deny", principal=(APP,), action=("kms:Decrypt",)),
    )
    out = run_authorize(denied, request())
    assert out["decision"] == "Deny" and out["decided_by"] == ["deny"]
    assert out["stages"] == list(STAGES)

    refused = run_authorize(policy(statement("a")), {"principal": APP})
    assert refused["stage"] == "principals" and refused["stages"] == list(STAGES[:2])
    assert refused["decision"] == "" and refused["grants_used"] == []