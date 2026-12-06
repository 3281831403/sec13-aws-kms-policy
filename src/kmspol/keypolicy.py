"""AWS KMS key policy: principals, grants and encryption context conditions."""

from __future__ import annotations

import re

ERROR = "invalid kms key policy request"
VERSION = "2012-10-17"
EFFECTS = ("Allow", "Deny")
OPERATIONS = ("Encrypt", "Decrypt", "GenerateDataKey", "DescribeKey", "CreateGrant", "RetireGrant")
STAGES = ("policy", "principals", "actions", "context", "grants", "verdict")
MAX_STATEMENTS = 6
MAX_PRINCIPALS = 4
MAX_ACTIONS = 6
MAX_CONTEXT = 8
MAX_GRANTS = 8
MAX_TEXT = 128


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _items(raw, limit):
    if not isinstance(raw, (list, tuple)) or not 1 <= len(raw) <= limit:
        raise ValueError(ERROR)
    return [_text(item, MAX_TEXT) for item in raw]


def _glob_match(pattern, value, fold=False):
    """Anchored asterisk match: '*' spans any run, every other char is literal."""
    regex = "".join(".*" if char == "*" else re.escape(char) for char in pattern)
    flags = re.IGNORECASE if fold else 0
    return re.fullmatch(regex, value, flags) is not None


def _principals(block):
    if not isinstance(block, dict) or set(block) != {"AWS"}:
        raise ValueError(ERROR)
    return _items(block["AWS"], MAX_PRINCIPALS)


def _action_match(pattern, action):
    return _glob_match(pattern, action, fold=True)


def _principal_match(pattern, request):
    if pattern == "*":
        return True
    if len(pattern) == 12 and pattern.isdigit():
        return pattern == request["account"]
    return _glob_match(pattern, request["principal"])


def _grant_operation(operations, action):
    if operations == "All":
        return True
    name = action.split(":", 1)[1].lower() if ":" in action else action.lower()
    return any(item.lower() == name for item in operations)


def _grant_context(constraints, context):
    if not constraints:
        return True
    return constraints == context

def _condition_true(key, expected, request):
    if key.startswith("kms:EncryptionContext:"):
        name = key[len("kms:EncryptionContext:"):]
        actual = request["encryption_context"].get(name)
        return actual is not None and actual == expected
    if key == "kms:EncryptionContextKeys":
        names = expected.split(",")
        return sorted(names) == sorted(request["encryption_context"])
    if key == "kms:ViaService":
        service = request["via_service"]
        return service is not None and service.lower() == expected.lower()
    if key == "kms:CallerAccount":
        return expected == request["account"]
    if key == "aws:PrincipalArn":
        return _glob_match(expected, request["principal"])
    raise ValueError(ERROR)


def _check_condition_key(key, value):
    name = _text(key, 64)
    if name.startswith("kms:EncryptionContext:"):
        suffix = name[len("kms:EncryptionContext:"):]
        if not suffix or not suffix.replace("-", "").replace("_", "").isalnum():
            raise ValueError(ERROR)
        return name, _text(value, MAX_TEXT)
    if name == "kms:EncryptionContextKeys":
        return name, _text(value, MAX_TEXT)
    if name == "kms:ViaService":
        return name, _text(value, MAX_TEXT)
    if name == "kms:CallerAccount":
        account = _text(value, 12)
        if len(account) != 12 or not account.isdigit():
            raise ValueError(ERROR)
        return name, account
    if name == "aws:PrincipalArn":
        return name, _text(value, MAX_TEXT)
    raise ValueError(ERROR)


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "version": VERSION,
        "effects": list(EFFECTS),
        "operations": list(OPERATIONS),
        "stages": list(STAGES),
        "max_statements": MAX_STATEMENTS,
        "max_grants": MAX_GRANTS,
        "max_context": MAX_CONTEXT,
    }


def normalize_request(request):
    """Validate the key operation request into a plain dictionary."""
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"principal", "account", "action", "encryption_context", "via_service"}:
        raise ValueError(ERROR)
    principal = _text(request["principal"], MAX_TEXT)
    if not principal.startswith("arn:"):
        raise ValueError(ERROR)
    account = _text(request["account"], 12)
    if len(account) != 12 or not account.isdigit():
        raise ValueError(ERROR)
    action = _text(request["action"], 48)
    if not action.startswith("kms:") or len(action) <= 4 or not _glob_match("kms:*", action):
        raise ValueError(ERROR)
    context = request["encryption_context"]
    if not isinstance(context, dict) or len(context) > MAX_CONTEXT:
        raise ValueError(ERROR)
    folded = {}
    for key in sorted(context):
        name = _text(key, 64)
        folded[name] = _text(context[key], MAX_TEXT)
    via = request["via_service"]
    if via is not None:
        via = _text(via, 64)
    return {
        "principal": principal,
        "account": account,
        "action": action,
        "encryption_context": folded,
        "via_service": via,
    }


def parse_policy(policy):
    """Validate the key policy envelope and the statement list."""
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    if set(policy) != {"version", "statements"}:
        raise ValueError(ERROR)
    if policy["version"] != VERSION:
        raise ValueError(ERROR)
    raw = policy["statements"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_STATEMENTS:
        raise ValueError(ERROR)
    statements = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if not set(item) <= {"sid", "effect", "principal", "action", "resource", "condition"}:
            raise ValueError(ERROR)
        if not {"sid", "effect", "principal", "action", "resource"} <= set(item):
            raise ValueError(ERROR)
        sid = _text(item["sid"], 16)
        if sid in seen:
            raise ValueError(ERROR)
        seen.add(sid)
        effect = item["effect"]
        if effect not in EFFECTS:
            raise ValueError(ERROR)
        if item["resource"] != "*":
            raise ValueError(ERROR)
        block = item.get("condition", {})
        if not isinstance(block, dict) or len(block) > 3:
            raise ValueError(ERROR)
        conditions = {}
        for operator in sorted(block):
            if operator != "StringEquals":
                raise ValueError(ERROR)
            pairs = block[operator]
            if not isinstance(pairs, dict) or not 1 <= len(pairs) <= 3:
                raise ValueError(ERROR)
            keyed = {}
            for key in sorted(pairs):
                name, value = _check_condition_key(key, pairs[key])
                keyed[name] = value
            conditions[operator] = keyed
        statements.append(
            {
                "sid": sid,
                "effect": effect,
                "principal": sorted(_principals(item["principal"])),
                "action": sorted(_items(item["action"], MAX_ACTIONS)),
                "condition": conditions,
            }
        )
    statements.sort(key=lambda record: record["sid"])
    return {
        "state": "policy",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "version": VERSION,
        "statements": statements,
    }


def check_principals(state, request):
    """Keep the statements whose principal set covers the caller."""
    if state.get("state") != "policy":
        return state
    normalized = normalize_request(request)
    candidates = []
    for record in state["statements"]:
        if any(_principal_match(pattern, normalized) for pattern in record["principal"]):
            candidates.append(record)
    out = dict(state)
    out["request"] = normalized
    out["candidates"] = candidates
    out["state"] = "principals"
    out["stage"] = "principals"
    out["stages"] = list(STAGES[:2])
    return out


def check_actions(state):
    """Keep the statements whose action patterns cover the operation."""
    if state.get("state") != "principals":
        return state
    action = state["request"]["action"]
    narrowed = [
        record
        for record in state["candidates"]
        if any(_action_match(pattern, action) for pattern in record["action"])
    ]
    out = dict(state)
    out["action_candidates"] = narrowed
    out["state"] = "actions"
    out["stage"] = "actions"
    out["stages"] = list(STAGES[:3])
    return out


def check_context(state):
    """Evaluate encryption context and service conditions."""
    if state.get("state") != "actions":
        return state
    request = state["request"]
    matched = []
    for record in state["action_candidates"]:
        healthy = True
        for operator in sorted(record["condition"]):
            pairs = record["condition"][operator]
            for key in sorted(pairs):
                if not _condition_true(key, pairs[key], request):
                    healthy = False
                    break
            if not healthy:
                break
        matched.append({"sid": record["sid"], "effect": record["effect"], "ok": healthy})
    out = dict(state)
    out["matched"] = matched
    out["state"] = "context"
    out["stage"] = "context"
    out["stages"] = list(STAGES[:4])
    return out


def check_grants(state, grants):
    """Apply the grant list to the caller and the encryption context."""
    if state.get("state") != "context":
        return state
    if not isinstance(grants, (list, tuple)) or len(grants) > MAX_GRANTS:
        raise ValueError(ERROR)
    used = []
    for entry in grants:
        if not isinstance(entry, dict):
            raise ValueError(ERROR)
        if set(entry) != {"id", "grantee", "operations", "context", "retiring"}:
            raise ValueError(ERROR)
        gid = _text(entry["id"], 16)
        if not gid.startswith("g-") or not gid[2:].isdigit():
            raise ValueError(ERROR)
        grantee = _text(entry["grantee"], MAX_TEXT)
        operations = entry["operations"]
        if operations != "All":
            if isinstance(operations, str):
                operations = [_text(operations, MAX_TEXT)]
            else:
                operations = _items(operations, MAX_ACTIONS)
        context = entry["context"]
        if context is None:
            context = {}
        elif not isinstance(context, dict) or len(context) > 4:
            raise ValueError(ERROR)
        retiring = entry["retiring"]
        if not isinstance(retiring, bool):
            raise ValueError(ERROR)
        if retiring:
            continue
        if grantee != state["request"]["principal"]:
            continue
        if not _grant_operation(operations, state["request"]["action"]):
            continue
        if not _grant_context(context, state["request"]["encryption_context"]):
            continue
        used.append(gid)
    out = dict(state)
    out["grants_used"] = sorted(set(used))
    out["grant_allows"] = bool(used)
    out["state"] = "grants"
    out["stage"] = "grants"
    out["stages"] = list(STAGES[:5])
    return out


def decide(state):
    """Apply explicit deny precedence over statements and grants."""
    if state.get("state") != "grants":
        return state
    matched = state["matched"]
    denies = sorted(item["sid"] for item in matched if item["ok"] and item["effect"] == "Deny")
    allows = sorted(item["sid"] for item in matched if item["ok"] and item["effect"] == "Allow")
    out = dict(state)
    if denies:
        out["decision"], out["reason"], out["decided_by"] = "Deny", "explicit_deny", denies
    elif allows:
        out["decision"], out["reason"], out["decided_by"] = "Allow", "allowed", allows
    elif state["grant_allows"]:
        out["decision"], out["reason"], out["decided_by"] = "Allow", "granted", []
    else:
        out["decision"], out["reason"], out["decided_by"] = "Deny", "implicit_deny", []
    out["state"] = "decided"
    out["stage"] = "decision"
    out["stages"] = list(STAGES)
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "decision": "",
        "matched": [],
        "decided_by": [],
        "grants_used": [],
        "principal": "",
        "action": "",
    }


def run_authorize(policy, request, grants=()):
    """Walk policy, principals, actions, context, grants and verdict."""
    try:
        parsed = parse_policy(policy)
    except ValueError:
        return _reject("policy", "policy_malformed")
    try:
        scored = check_principals(parsed, request)
    except ValueError:
        return _reject("principals", "request_malformed")
    try:
        narrowed = check_actions(scored)
    except ValueError:
        return _reject("actions", "action_refused")
    try:
        evaluated = check_context(narrowed)
    except ValueError:
        return _reject("context", "context_refused")
    try:
        granted = check_grants(evaluated, grants)
    except ValueError:
        return _reject("grants", "grant_refused")
    try:
        decided = decide(granted)
    except ValueError:
        return _reject("verdict", "decision_refused")
    return {
        "state": "authorized",
        "stage": "verdict",
        "reason": decided["reason"],
        "stages": list(STAGES),
        "decision": decided["decision"],
        "matched": [item["sid"] for item in decided["matched"] if item["ok"]],
        "decided_by": list(decided["decided_by"]),
        "grants_used": list(decided["grants_used"]),
        "principal": decided["request"]["principal"],
        "action": decided["request"]["action"],
    }