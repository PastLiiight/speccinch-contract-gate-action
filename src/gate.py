from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
from typing import Any

SKIP_DIRS = {".git", ".gradle", ".idea", "build", "target", "out", "dist", "node_modules", ".venv", "venv", "vendor", "generated"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}

PROTO_MSG_RE = re.compile(r"^\s*message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
PROTO_SVC_RE = re.compile(r"^\s*service\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
PROTO_ENUM_RE = re.compile(r"^\s*enum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")
PROTO_FIELD_RE = re.compile(r"^\s*(?:(repeated|optional|required)\s+)?([A-Za-z0-9_.<>,\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\b")
PROTO_RPC_RE = re.compile(r"^\s*rpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)")
PROTO_ENUM_VAL_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\b")
PROTO_RESERVED_RE = re.compile(r"^\s*reserved\s+(.+);")

GQL_TYPE_RE = re.compile(r"^\s*(?:extend\s+)?(type|input|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{]*\{")
GQL_FIELD_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([^\s@#]+)")
GQL_ENUM_VAL_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\b")

TS_IFACE_RE = re.compile(r"^\s*export\s+(?:interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*)?\{")
TS_UNION_RE = re.compile(r"^\s*export\s+type\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;{]+);?")
TS_PROP_RE = re.compile(r"^\s*(?:readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)(\??)\s*:\s*([^;]+?);?\s*$")

WEBHOOK_SIG_RE = re.compile(r"(?i)\b(?:x-signature|x-hub-signature|webhook-signature|stripe-signature|hmac|x-webhook-signature)\b")
TOKEN_REDACT_RE = re.compile(r"(?i)\b(?:sk_live_|rk_live_|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{16,})[A-Za-z0-9_-]*\b")


def redact_secrets(text: str) -> str:
    return TOKEN_REDACT_RE.sub("[REDACTED_TOKEN]", text) if text else text


def unquote(s: str) -> str:
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def fingerprint(rule_id: str, rel_path: str, symbol: str) -> str:
    norm = re.sub(r"\s+", " ", symbol.strip())[:180]
    digest = hashlib.sha256(f"{rule_id}|{rel_path.replace(chr(92), '/')}|{norm}".encode("utf-8")).hexdigest()[:16].upper()
    return f"SC-{digest}"


def is_contract_file(rel_path: str) -> bool:
    low = rel_path.lower().replace("\\", "/")
    name = low.rsplit("/", 1)[-1]
    if name in (".speccinch.yml", ".speccinch-baseline.json"):
        return False
    if low.endswith((".proto", ".graphql", ".graphqls", ".gql", ".avsc", ".schema.json", ".dto.ts", ".contract.ts", ".types.ts")):
        return True
    if low.endswith((".ts", ".d.ts")) and any(k in low for k in ("/contracts/", "/dto/", "/api/")) or low.startswith(("contracts/", "api/")):
        return True
    if low.endswith((".yaml", ".yml", ".json")):
        return any(k in name for k in ("openapi", "swagger", "asyncapi", "schema", "contract", "webhook")) or any(
            k in low for k in ("/openapi/", "/api/", "/specs/", "/schemas/", "/events/", "/contracts/")
        )
    return False


def detect_protocol(rel_path: str, content: str) -> str:
    low = rel_path.lower()
    if low.endswith(".proto"):
        return "Protobuf / gRPC"
    if low.endswith((".graphql", ".graphqls", ".gql")):
        return "GraphQL"
    if low.endswith((".avsc", ".schema.json")):
        return "JSON Schema / Avro"
    if low.endswith(".ts"):
        return "TypeScript DTO"
    if "asyncapi" in low or "asyncapi:" in content:
        return "AsyncAPI / Event"
    return "OpenAPI 3"


def load_baseline(root: pathlib.Path) -> set[str]:
    bf = root / ".speccinch-baseline.json"
    if not bf.is_file():
        return set()
    try:
        data = json.loads(bf.read_text(encoding="utf-8"))
        return {str(x).strip() for x in data.get("findingIds", []) if str(x).strip()}
    except Exception:
        return set()


def run_git(root: pathlib.Path, args: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return -1, ""


def resolve_base_ref(root: pathlib.Path, requested: str) -> str | None:
    candidates: list[str] = []
    if requested.strip():
        candidates.append(requested.strip())
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    candidates.extend(["origin/main", "main", "origin/master", "master", "HEAD~1"])
    for ref in candidates:
        if ref.startswith("-"):
            continue
        rc, _ = run_git(root, ["rev-parse", "--verify", "--quiet", ref])
        if rc == 0:
            return ref
    return None


def collect_git_pairs(root: pathlib.Path, base_ref: str, path_prefix: str) -> list[tuple[str, str | None, str | None]]:
    rc, is_repo = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or is_repo.strip() != "true":
        return []
    resolved = resolve_base_ref(root, base_ref)
    base_oid = "HEAD"
    head_ref = ""
    names_out = ""
    if resolved:
        rc_mb, mb = run_git(root, ["merge-base", resolved, "HEAD"])
        cand_oid = mb.strip() if rc_mb == 0 and mb.strip() else resolved
        rc_f, diff_names = run_git(root, ["diff", "--name-only", f"{cand_oid}...HEAD"])
        if rc_f == 0 and diff_names.strip():
            base_oid = cand_oid
            head_ref = "HEAD"
            names_out = diff_names
    if not names_out.strip():
        base_oid = resolved if resolved else "HEAD"
        head_ref = ""
        rc_w, work_names = run_git(root, ["diff", "--name-only", base_oid])
        if rc_w != 0 or not work_names.strip():
            return []
        names_out = work_names
    norm_prefix = path_prefix.replace("\\", "/").strip("./")
    pairs: list[tuple[str, str | None, str | None]] = []
    for raw_name in names_out.splitlines():
        rel = raw_name.strip().replace("\\", "/")
        if not rel or not is_contract_file(rel):
            continue
        if norm_prefix and not (rel == norm_prefix or rel.startswith(norm_prefix + "/")):
            continue
        rc_b, b_txt = run_git(root, ["show", f"{base_oid}:{rel}"])
        base_txt = b_txt if rc_b == 0 else None
        if head_ref:
            rc_h, h_txt = run_git(root, ["show", f"{head_ref}:{rel}"])
            head_txt = h_txt if rc_h == 0 else None
        else:
            fp = root / rel
            head_txt = fp.read_text(encoding="utf-8", errors="ignore") if fp.is_file() else None
        if base_txt is not None or head_txt is not None:
            pairs.append((rel, base_txt, head_txt))
    return pairs


def collect_compare_pairs(base_dir: pathlib.Path, head_dir: pathlib.Path) -> list[tuple[str, str | None, str | None]]:
    rels: set[str] = set()
    for d in (base_dir, head_dir):
        if not d.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(d):
            dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS]
            for fn in filenames:
                fp = pathlib.Path(dirpath) / fn
                rel = str(fp.relative_to(d)).replace("\\", "/")
                if is_contract_file(rel):
                    rels.add(rel)
    pairs: list[tuple[str, str | None, str | None]] = []
    for rel in sorted(rels):
        bf = base_dir / rel
        hf = head_dir / rel
        b_txt = bf.read_text(encoding="utf-8", errors="ignore") if bf.is_file() else None
        h_txt = hf.read_text(encoding="utf-8", errors="ignore") if hf.is_file() else None
        pairs.append((rel, b_txt, h_txt))
    return pairs


def expand_brace_statements(text: str, split_semicolon: bool, comment_prefix: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for idx, raw in enumerate(text.splitlines(), 1):
        cleaned = raw.split(comment_prefix, 1)[0].strip()
        if not cleaned:
            continue
        buf: list[str] = []
        in_s = False
        in_d = False
        for ch in cleaned:
            if ch == "'" and not in_d:
                in_s = not in_s
                buf.append(ch)
            elif ch == '"' and not in_s:
                in_d = not in_d
                buf.append(ch)
            elif not in_s and not in_d and ch == "{":
                buf.append("{")
                s = "".join(buf).strip()
                if s:
                    out.append((idx, s))
                buf.clear()
            elif not in_s and not in_d and ch == "}":
                s = "".join(buf).strip()
                if s:
                    out.append((idx, s))
                out.append((idx, "}"))
                buf.clear()
            elif not in_s and not in_d and split_semicolon and ch == ";":
                buf.append(";")
                s = "".join(buf).strip()
                if s:
                    out.append((idx, s))
                buf.clear()
            else:
                buf.append(ch)
        tail = "".join(buf).strip()
        if tail:
            out.append((idx, tail))
    return out


def parse_openapi(text: str) -> dict[str, Any]:
    ops: dict[str, tuple[int, bool]] = {}
    props: dict[str, tuple[str, int]] = {}
    reqs: dict[str, tuple[set[str], int]] = {}
    enums: dict[str, tuple[set[str], int]] = {}
    has_global_sec = False
    section = ""
    cur_path: str | None = None
    cur_op: str | None = None
    cur_op_ind = -1
    cur_schema: str | None = None
    in_props_ind = -1
    cur_prop: str | None = None
    cur_prop_ind = -1
    in_req_ind = -1
    in_enum_ind = -1
    req_scope = "root"
    enum_scope = "root"
    lines = text.splitlines()

    for idx, raw in enumerate(lines):
        st = raw.strip()
        if not st or st.startswith("#"):
            continue
        ind = len(raw) - len(raw.lstrip(" \t"))
        if ind == 0 and ":" in st:
            k = st.split(":", 1)[0].strip()
            section = k
            if k == "security" and st.split(":", 1)[1].strip() != "[]":
                has_global_sec = True
            cur_path = cur_op = cur_schema = cur_prop = None
            in_props_ind = in_req_ind = in_enum_ind = -1
            continue
        if in_req_ind >= 0 and ind > in_req_ind and st.startswith("-"):
            it = unquote(st[1:].strip())
            if it:
                reqs.setdefault(req_scope, (set(), idx + 1))[0].add(it)
            continue
        elif in_req_ind >= 0 and ind <= in_req_ind:
            in_req_ind = -1
        if in_enum_ind >= 0 and ind > in_enum_ind and st.startswith("-"):
            it = unquote(st[1:].strip())
            if it:
                enums.setdefault(enum_scope, (set(), idx + 1))[0].add(it)
            continue
        elif in_enum_ind >= 0 and ind <= in_enum_ind:
            in_enum_ind = -1

        if section == "paths":
            if ind == 2 and st.startswith("/") and st.endswith(":"):
                cur_path = st[:-1].strip()
                cur_op = None
                continue
            if cur_path and ind == 4 and ":" in st:
                m = st.split(":", 1)[0].strip().lower()
                if m in HTTP_METHODS:
                    cur_op = f"{m.upper()} {cur_path}"
                    cur_op_ind = ind
                    ops[cur_op] = (idx + 1, False)
                    continue
            if cur_op and ind > cur_op_ind and st.startswith("security:"):
                v = st.split(":", 1)[1].strip()
                ops[cur_op] = (ops[cur_op][0], v != "[]")
                continue

        if section in ("components", "definitions"):
            if ((section == "components" and ind == 4) or (section == "definitions" and ind == 2)) and st.endswith(":") and st != "schemas:":
                cand = st[:-1].strip()
                if cand not in ("properties", "parameters", "securitySchemes"):
                    cur_schema = cand
                    in_props_ind = -1
                    cur_prop = None
                    continue

        scope = cur_schema or cur_op or "root"
        if st == "properties:":
            in_props_ind = ind
            cur_prop = None
            continue
        if in_props_ind >= 0 and ind <= in_props_ind:
            in_props_ind = -1
            cur_prop = None
        if in_props_ind >= 0 and ind == in_props_ind + 2 and ":" in st and not st.startswith("-"):
            cur_prop = st.split(":", 1)[0].strip()
            cur_prop_ind = ind
            props.setdefault(f"{scope}.{cur_prop}", ("object", idx + 1))
            continue
        if cur_prop and ind > cur_prop_ind and st.startswith("type:"):
            tv = unquote(st.split(":", 1)[1].strip())
            key = f"{scope}.{cur_prop}"
            props[key] = (tv, props.get(key, ("object", idx + 1))[1])
            continue
        if st.startswith("required:"):
            rest = st.split(":", 1)[1].strip()
            req_scope = scope
            if rest.startswith("[") and rest.endswith("]"):
                for part in rest[1:-1].split(","):
                    it = unquote(part.strip())
                    if it:
                        reqs.setdefault(req_scope, (set(), idx + 1))[0].add(it)
            elif not rest:
                in_req_ind = ind
            continue
        if st.startswith("enum:"):
            rest = st.split(":", 1)[1].strip()
            enum_scope = f"{scope}.{cur_prop}" if cur_prop else scope
            if rest.startswith("[") and rest.endswith("]"):
                for part in rest[1:-1].split(","):
                    it = unquote(part.strip())
                    if it:
                        enums.setdefault(enum_scope, (set(), idx + 1))[0].add(it)
            elif not rest:
                in_enum_ind = ind

    return {"ops": ops, "props": props, "reqs": reqs, "enums": enums, "global_sec": has_global_sec}


def parse_proto(text: str) -> dict[str, Any]:
    msgs: dict[str, int] = {}
    fields: dict[str, list[dict[str, Any]]] = {}
    reserved: dict[str, set[int]] = {}
    rpcs: dict[str, tuple[str, int]] = {}
    enums: dict[str, tuple[dict[str, int], int]] = {}
    cur_kind = ""
    cur_name = ""
    depth = 0
    for ln, cleaned in expand_brace_statements(text, True, "//"):
        if depth == 0:
            m = PROTO_MSG_RE.match(cleaned)
            if m:
                cur_kind, cur_name = "message", m.group(1)
                msgs[cur_name] = ln
                fields.setdefault(cur_name, [])
                reserved.setdefault(cur_name, set())
            else:
                ms = PROTO_SVC_RE.match(cleaned)
                if ms:
                    cur_kind, cur_name = "service", ms.group(1)
                else:
                    me = PROTO_ENUM_RE.match(cleaned)
                    if me:
                        cur_kind, cur_name = "enum", me.group(1)
                        enums.setdefault(cur_name, ({}, ln))
        elif depth == 1:
            if cur_kind == "message":
                rm = PROTO_RESERVED_RE.match(cleaned)
                if rm:
                    for tok in rm.group(1).split(","):
                        t = tok.strip()
                        if t.isdigit():
                            reserved[cur_name].add(int(t))
                else:
                    fm = PROTO_FIELD_RE.match(cleaned)
                    if fm:
                        card = (fm.group(1) or "").strip()
                        ft = re.sub(r"\s+", " ", fm.group(2).strip())
                        fn = fm.group(3).strip()
                        tag = int(fm.group(4))
                        if not ft.startswith(("reserved", "option")):
                            fields[cur_name].append({"name": fn, "type": ft, "card": card, "tag": tag, "line": ln})
            elif cur_kind == "service":
                rm = PROTO_RPC_RE.match(cleaned)
                if rm:
                    sig = f"{(rm.group(2) or '').strip()}{rm.group(3)}->{(rm.group(4) or '').strip()}{rm.group(5)}"
                    rpcs[f"{cur_name}.{rm.group(1)}"] = (sig, ln)
            elif cur_kind == "enum":
                em = PROTO_ENUM_VAL_RE.match(cleaned)
                if em:
                    enums[cur_name][0][em.group(1)] = int(em.group(2))
        depth += cleaned.count("{") - cleaned.count("}")
        if depth <= 0:
            depth = 0
            cur_kind = cur_name = ""
    return {"msgs": msgs, "fields": fields, "reserved": reserved, "rpcs": rpcs, "enums": enums}


def parse_graphql(text: str) -> dict[str, Any]:
    kinds: dict[str, tuple[str, int]] = {}
    fields: dict[str, dict[str, dict[str, Any]]] = {}
    enums: dict[str, tuple[set[str], int]] = {}
    cur_kind = cur_type = ""
    depth = 0
    for ln, cleaned in expand_brace_statements(text, False, "#"):
        if depth == 0:
            m = GQL_TYPE_RE.match(cleaned)
            if m:
                cur_kind, cur_type = m.group(1), m.group(2)
                kinds[cur_type] = (cur_kind, ln)
                if cur_kind == "enum":
                    enums.setdefault(cur_type, (set(), ln))
                else:
                    fields.setdefault(cur_type, {})
        elif depth == 1:
            if cur_kind == "enum":
                if not cleaned.startswith(("}", '"')):
                    em = GQL_ENUM_VAL_RE.match(cleaned)
                    if em:
                        enums[cur_type][0].add(em.group(1))
            else:
                fm = GQL_FIELD_RE.match(cleaned)
                if fm:
                    args: dict[str, str] = {}
                    for part in (fm.group(2) or "").split(","):
                        if ":" in part:
                            an, at = part.split(":", 1)
                            args[an.strip()] = at.split("=", 1)[0].strip()
                    fields[cur_type][fm.group(1)] = {"args": args, "ret": fm.group(3).strip(), "line": ln}
        depth += cleaned.count("{") - cleaned.count("}")
        if depth <= 0:
            depth = 0
            cur_kind = cur_type = ""
    return {"kinds": kinds, "fields": fields, "enums": enums}


def parse_ts_dto(text: str) -> dict[str, Any]:
    ifaces: dict[str, tuple[dict[str, dict[str, Any]], int]] = {}
    unions: dict[str, tuple[set[str], int]] = {}
    cur_name = ""
    depth = 0
    for ln, cleaned in expand_brace_statements(text, True, "//"):
        if depth == 0:
            m = TS_IFACE_RE.match(cleaned)
            if m:
                cur_name = m.group(1)
                ifaces.setdefault(cur_name, ({}, ln))
            else:
                um = TS_UNION_RE.match(cleaned)
                if um and "|" in um.group(2) and ("'" in um.group(2) or '"' in um.group(2)):
                    lits = {unquote(x.strip()) for x in um.group(2).split("|") if x.strip()}
                    if lits:
                        unions[um.group(1)] = (lits, ln)
        elif depth == 1 and cur_name:
            pm = TS_PROP_RE.match(cleaned)
            if pm:
                ifaces[cur_name][0][pm.group(1)] = {"opt": pm.group(2) == "?", "type": re.sub(r"\s+", " ", pm.group(3).strip()), "line": ln}
        depth += cleaned.count("{") - cleaned.count("}")
        if depth <= 0:
            depth = 0
            cur_name = ""
    return {"ifaces": ifaces, "unions": unions}


def audit_pairs(pairs: list[tuple[str, str | None, str | None]], baseline: set[str]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    folded = 0
    protocols_by_file: dict[str, str] = {}

    for rel, base, head in pairs:
        proto = detect_protocol(rel, head or base or "")
        protocols_by_file[rel] = proto

        def add(rule_id: str, sev: str, sym: str, title: str, msg: str, ln: int, mig: str) -> None:
            nonlocal folded
            fid = fingerprint(rule_id, rel, sym)
            if fid in baseline:
                folded += 1
                return
            findings.append(
                {
                    "id": fid,
                    "ruleId": rule_id,
                    "severity": sev,
                    "protocol": proto,
                    "symbol": redact_secrets(sym),
                    "title": redact_secrets(title),
                    "message": redact_secrets(msg),
                    "filePath": rel,
                    "line": max(1, ln),
                    "migration": redact_secrets(mig),
                }
            )

        if base is not None and head is None:
            add("SC-CONTRACT-DELETED", "CRITICAL", rel, "Entire API contract file deleted", f"Deleting '{rel}' breaks all downstream consumers.", 1, "Deprecate operations before deleting contract file")
            continue
        if base is None or head is None:
            continue

        if proto in ("OpenAPI 3", "AsyncAPI / Event"):
            if proto == "AsyncAPI / Event":
                b_ch = {ln.strip()[:-1] for ln in base.splitlines() if ln.startswith("  ") and not ln.startswith("   ") and ln.strip().endswith(":")}
                h_ch = {ln.strip()[:-1] for ln in head.splitlines() if ln.startswith("  ") and not ln.startswith("   ") and ln.strip().endswith(":")}
                for rem in sorted(b_ch - h_ch):
                    add("SC-EVENT-CHANNEL-REMOVED", "CRITICAL", rem, f"AsyncAPI channel '{rem}' removed", "Orphans subscribed event consumers.", 1, f"Dual-publish to '{rem}' during cutover")
                if WEBHOOK_SIG_RE.search(base) and not WEBHOOK_SIG_RE.search(head):
                    add("SC-EVENT-CHANNEL-REMOVED", "CRITICAL", "webhook.signature", "Webhook signature header removed", "Breaks webhook HMAC authenticity checks.", 1, "Retain X-Webhook-Signature header")
            bo, ho = parse_openapi(base), parse_openapi(head)
            for op, (ln, had_sec) in bo["ops"].items():
                if op not in ho["ops"]:
                    add("SC-OAPI-PATH-REMOVED", "CRITICAL", op, f"REST endpoint '{op}' removed", "Returns 404/405 for live SDK clients.", ln, "Keep endpoint with deprecated: true")
                elif had_sec and not ho["ops"][op][1] and not ho["global_sec"]:
                    add("SC-OAPI-AUTH-DROPPED", "CRITICAL", f"{op} security", f"Security removed from '{op}'", "Exposes previously authenticated endpoint.", ho["ops"][op][0], "Restore security scheme binding")
            if bo["global_sec"] and not ho["global_sec"]:
                add("SC-OAPI-AUTH-DROPPED", "CRITICAL", "root.security", "Top-level OpenAPI security removed", "Disables default authentication.", 1, "Restore root security binding")
            for pk, (bt, ln) in bo["props"].items():
                if pk not in ho["props"]:
                    add("SC-OAPI-PROP-REMOVED", "CRITICAL", pk, f"Schema property '{pk}' removed", "Breaks typed SDK deserializers.", ln, "Mark property deprecated: true instead of deleting")
                elif ho["props"][pk][0] != bt:
                    add("SC-OAPI-TYPE-CHANGED", "CRITICAL", pk, f"Property '{pk}' type changed ({bt} -> {ho['props'][pk][0]})", "Breaks JSON parsing in clients.", ho["props"][pk][1], "Add a new versioned field name")
            for sc, (hset, ln) in ho["reqs"].items():
                bset = bo["reqs"].get(sc, (set(), 1))[0]
                if sc in bo["reqs"] or sc in bo["ops"] or any(k.startswith(f"{sc}.") for k in bo["props"]):
                    for rf in sorted(hset - bset):
                        add("SC-OAPI-REQ-ADDED", "CRITICAL", f"{sc}.{rf}", f"New required field '{rf}' added to '{sc}'", "Rejects legacy clients with HTTP 400.", ln, "Keep field optional with server default")
            for sc, (bset, ln) in bo["enums"].items():
                if sc in ho["enums"]:
                    for rem in sorted(bset - ho["enums"][sc][0]):
                        add("SC-OAPI-ENUM-NARROWED", "HIGH", f"{sc}={rem}", f"Enum value '{rem}' removed from '{sc}'", "Rejects existing client payloads.", ho["enums"][sc][1], f"Retain '{rem}' in enum list")

        elif proto == "Protobuf / gRPC":
            bp, hp = parse_proto(base), parse_proto(head)
            for rk, (bsig, ln) in bp["rpcs"].items():
                if rk not in hp["rpcs"]:
                    add("SC-PROTO-RPC-REMOVED", "CRITICAL", rk, f"gRPC method '{rk}' removed", "Returns UNIMPLEMENTED to deployed callers.", ln, "Mark RPC option deprecated = true")
                elif hp["rpcs"][rk][0] != bsig:
                    add("SC-PROTO-TYPE-CHANGED", "CRITICAL", rk, f"gRPC signature changed on '{rk}'", "Breaks binary wire framing.", hp["rpcs"][rk][1], "Introduce a V2 RPC method")
            for msg, bfields in bp["fields"].items():
                if msg not in hp["fields"]:
                    add("SC-PROTO-RPC-REMOVED", "CRITICAL", f"message {msg}", f"Protobuf message '{msg}' removed", "Breaks generated stubs.", bp["msgs"].get(msg, 1), "Keep message deprecated")
                    continue
                h_by_name = {f["name"]: f for f in hp["fields"][msg]}
                h_by_tag = {f["tag"]: f for f in hp["fields"][msg]}
                h_res = hp["reserved"].get(msg, set())
                for bf in bfields:
                    hf_n = h_by_name.get(bf["name"])
                    hf_t = h_by_tag.get(bf["tag"])
                    if hf_n is None and hf_t is not None and hf_t["name"] != bf["name"]:
                        add("SC-PROTO-TAG-CHANGED", "CRITICAL", f"{msg}.#{bf['tag']}", f"Wire tag #{bf['tag']} reassigned ('{bf['name']}' -> '{hf_t['name']}')", "Corrupts live binary payloads.", hf_t["line"], f"reserved {bf['tag']}; assign new tag to {hf_t['name']}")
                    elif hf_n is None and bf["tag"] not in h_res:
                        add("SC-PROTO-FIELD-REMOVED", "CRITICAL", f"{msg}.{bf['name']}", f"Protobuf field '{bf['name']} = {bf['tag']}' removed without reserved", "Risks future wire tag reuse.", hp["msgs"].get(msg, bf["line"]), f"reserved {bf['tag']}; reserved \"{bf['name']}\";")
                    elif hf_n is not None:
                        if hf_n["tag"] != bf["tag"]:
                            add("SC-PROTO-TAG-CHANGED", "CRITICAL", f"{msg}.{bf['name']}", f"Wire tag changed on '{bf['name']}' (#{bf['tag']} -> #{hf_n['tag']})", "Breaks binary deserialization.", hf_n["line"], f"Restore original tag = {bf['tag']}")
                        if hf_n["type"] != bf["type"] or hf_n["card"] != bf["card"]:
                            add("SC-PROTO-TYPE-CHANGED", "CRITICAL", f"{msg}.{bf['name']}", f"Wire type changed on '{bf['name']}' ({bf['type']} -> {hf_n['type']})", "Breaks binary decoding.", hf_n["line"], "Keep original field and add a v2 field with new tag")
            for en, (bvals, ln) in bp["enums"].items():
                if en in hp["enums"]:
                    for ev in sorted(set(bvals) - set(hp["enums"][en][0])):
                        add("SC-PROTO-ENUM-BREAK", "HIGH", f"{en}.{ev}", f"Protobuf enum value '{en}.{ev}' removed", "Breaks compiled clients.", hp["enums"][en][1], f"Keep {ev} with [deprecated = true]")

        elif proto == "GraphQL":
            bg, hg = parse_graphql(base), parse_graphql(head)
            for tn, bfields in bg["fields"].items():
                if tn not in hg["fields"]:
                    add("SC-GQL-FIELD-REMOVED", "CRITICAL", tn, f"GraphQL type '{tn}' removed", "Breaks client queries.", bg["kinds"].get(tn, ("type", 1))[1], "Deprecate fields instead of deleting type")
                    continue
                for fn, bf in bfields.items():
                    hf = hg["fields"][tn].get(fn)
                    if hf is None:
                        add("SC-GQL-FIELD-REMOVED", "CRITICAL", f"{tn}.{fn}", f"GraphQL field '{tn}.{fn}' removed", "Fails client query validation.", bf["line"], f"{fn}: {bf['ret']} @deprecated")
                    else:
                        if hf["ret"] != bf["ret"]:
                            add("SC-GQL-TYPE-CHANGED", "CRITICAL", f"{tn}.{fn}", f"GraphQL field '{tn}.{fn}' type changed ({bf['ret']} -> {hf['ret']})", "Breaks client codegen.", hf["line"], f"Keep {fn} as {bf['ret']} and add {fn}V2")
                        for an, hat in hf["args"].items():
                            bat = bf["args"].get(an)
                            if (bat is None and hat.endswith("!")) or (bat is not None and not bat.endswith("!") and hat.endswith("!")):
                                add("SC-GQL-ARG-REQUIRED", "CRITICAL", f"{tn}.{fn}({an})", f"Required GraphQL arg '{an}: {hat}' broke callers", "Rejects existing queries.", hf["line"], f"Keep {an} nullable")
            for en, (bvals, ln) in bg["enums"].items():
                if en in hg["enums"]:
                    for ev in sorted(bvals - hg["enums"][en][0]):
                        add("SC-GQL-ENUM-REMOVED", "HIGH", f"{en}.{ev}", f"GraphQL enum value '{en}.{ev}' removed", "Breaks clients handling value.", hg["enums"][en][1], f"{ev} @deprecated")

        elif proto == "JSON Schema / Avro":
            try:
                bo, ho = json.loads(base), json.loads(head)
            except Exception:
                continue
            if isinstance(bo.get("fields"), list) and isinstance(ho.get("fields"), list):
                bm = {f["name"]: f for f in bo["fields"] if isinstance(f, dict) and "name" in f}
                hm = {f["name"]: f for f in ho["fields"] if isinstance(f, dict) and "name" in f}
                for fn, bf in bm.items():
                    if fn not in hm:
                        add("SC-EVENT-SCHEMA-BREAK", "CRITICAL", fn, f"Avro field '{fn}' removed", "Breaks Avro readers.", 1, "Keep nullable field with default: null")
                    elif str(bf.get("type")) != str(hm[fn].get("type")):
                        add("SC-EVENT-SCHEMA-BREAK", "CRITICAL", fn, f"Avro field '{fn}' type changed", "Breaks Schema Registry compatibility.", 1, f"Add versioned field {fn}_v2 with default")
                for fn, hf in hm.items():
                    if fn not in bm and "default" not in hf:
                        add("SC-EVENT-SCHEMA-BREAK", "CRITICAL", fn, f"New Avro field '{fn}' missing default", "Violates BACKWARD compatibility.", 1, "Add \"default\": null")
            elif isinstance(bo.get("properties"), dict) and isinstance(ho.get("properties"), dict):
                breq = set(bo.get("required") or [])
                hreq = set(ho.get("required") or [])
                for fn, bv in bo["properties"].items():
                    if fn not in ho["properties"]:
                        add("SC-EVENT-SCHEMA-BREAK", "CRITICAL", fn, f"JSON Schema property '{fn}' removed", "Breaks downstream parsers.", 1, "Keep property marked deprecated")
                    elif isinstance(bv, dict) and isinstance(ho["properties"][fn], dict) and bv.get("type") != ho["properties"][fn].get("type"):
                        add("SC-EVENT-SCHEMA-BREAK", "CRITICAL", fn, f"JSON Schema property '{fn}' type changed", "Fails strict schema validators.", 1, f"Add new field {fn}_v2")
                for added in sorted(hreq - breq):
                    add("SC-EVENT-SCHEMA-BREAK", "CRITICAL", f"required.{added}", f"New required JSON Schema property '{added}'", "Breaks existing producers.", 1, "Keep property optional")

        elif proto == "TypeScript DTO":
            bt, ht = parse_ts_dto(base), parse_ts_dto(head)
            for iface, (bfields, ln) in bt["ifaces"].items():
                if iface not in ht["ifaces"]:
                    add("SC-TS-DTO-BREAK", "CRITICAL", iface, f"Exported TS DTO '{iface}' removed", "Breaks SDK consumers.", ln, f"Keep {iface} exported with @deprecated")
                    continue
                hfields = ht["ifaces"][iface][0]
                for fn, bf in bfields.items():
                    if fn not in hfields:
                        add("SC-TS-DTO-BREAK", "CRITICAL", f"{iface}.{fn}", f"Exported DTO field '{iface}.{fn}' removed", "Breaks TypeScript consumers.", bf["line"], f"{fn}?: {bf['type']};")
                    else:
                        hf = hfields[fn]
                        if bf["opt"] and not hf["opt"]:
                            add("SC-TS-DTO-BREAK", "CRITICAL", f"{iface}.{fn}", f"Optional DTO field '{iface}.{fn}?' tightened to required", "Breaks callers omitting field.", hf["line"], f"{fn}?: {hf['type']};")
                        if bf["type"] != hf["type"]:
                            add("SC-TS-DTO-BREAK", "CRITICAL", f"{iface}.{fn}", f"DTO field '{iface}.{fn}' type changed ({bf['type']} -> {hf['type']})", "Breaks SDK compilation.", hf["line"], f"{fn}: {bf['type']} | {hf['type']};")
            for un, (blits, ln) in bt["unions"].items():
                if un in ht["unions"]:
                    for rem in sorted(blits - ht["unions"][un][0]):
                        add("SC-TS-DTO-BREAK", "HIGH", f"{un}='{rem}'", f"Union literal '{rem}' removed from '{un}'", "Breaks callers matching literal.", ht["unions"][un][1], f"Retain '{rem}' in {un}")

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), f["filePath"], f["line"]))

    matrix: list[dict[str, Any]] = []
    for rel, proto in sorted(protocols_by_file.items()):
        ff = [f for f in findings if f["filePath"] == rel]
        brk = sum(1 for f in ff if f["severity"] in ("CRITICAL", "HIGH"))
        status = "BREAKING" if brk > 0 else ("CAUTION" if ff else "COMPATIBLE")
        bump = "MAJOR" if brk > 0 else ("MINOR" if ff else "PATCH")
        syms = ", ".join(dict.fromkeys(f["symbol"] for f in ff)) or "No breaking drift"
        matrix.append({"filePath": rel, "protocol": proto, "status": status, "bump": bump, "breaking": brk, "symbols": syms[:100]})
    return findings, matrix, folded


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rules_map.setdefault(
            f["ruleId"],
            {"id": f["ruleId"], "shortDescription": {"text": f["title"]}, "help": {"text": f["migration"]}},
        )
        level = "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning"
        results.append(
            {
                "ruleId": f["ruleId"],
                "level": level,
                "message": {"text": f"[{f['protocol']}] [{f['symbol']}] {f['title']}: {f['message']} | Migration: {f['migration']}"},
                "partialFingerprints": {"speccinchId": f["id"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["filePath"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SpecCinch Contract Gate",
                        "informationUri": "https://plugins.jetbrains.com/plugin/37460-speccinch--api-contract-breaking-change-gate--mcp",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_summary(verdict: str, bump: str, matrix: list[dict[str, Any]], findings: list[dict[str, Any]], folded: int) -> str:
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    lines = [
        f"## SpecCinch Multi-Protocol API Contract Gate — `{verdict}` (SemVer: `{bump}`)",
        "",
        f"- **Contracts Audited**: {len(matrix)} | **Breaking Changes**: {crit + high} (CRITICAL={crit}, HIGH={high}) | **Baseline Folded**: {folded}",
        "",
    ]
    if matrix:
        lines.append("### Consumer Blast-Radius Matrix")
        lines.append("| Contract File | Protocol | Status | SemVer | Breaking | Affected Symbols |")
        lines.append("| :--- | :--- | :--- | :--- | ---: | :--- |")
        for m in matrix[:25]:
            lines.append(f"| `{m['filePath']}` | {m['protocol']} | `{m['status']}` | `{m['bump']}` | {m['breaking']} | {m['symbols']} |")
        lines.append("")
    if not findings:
        lines.append("All checked OpenAPI, Protobuf, GraphQL, AsyncAPI, JSON Schema/Avro, and TypeScript contracts are backward-compatible.")
    else:
        lines.append("### Breaking Drift Findings")
        lines.append("| Severity | Protocol | Rule | Location | Drift |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in findings[:25]:
            lines.append(f"| `{f['severity']}` | {f['protocol']} | `{f['ruleId']}` | `{f['filePath']}:{f['line']}` | {f['title']} |")
    lines.extend(
        [
            "",
            "<details><summary>Catch breaking API & Protobuf drift locally before commit & in Claude Code / Cursor MCP</summary>",
            "",
            "Install [SpecCinch for JetBrains IDEs (#37460)](https://plugins.jetbrains.com/plugin/37460-speccinch--api-contract-breaking-change-gate--mcp) for real-time Commit Dialog blocking and a bundled zero-port `stdio` MCP server.",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)


def write_output(name: str, value: str) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main() -> int:
    mode = os.environ.get("SC_MODE", "diff").strip().lower()
    path_arg = os.environ.get("SC_PATH", ".").strip() or "."
    base_dir_arg = os.environ.get("SC_BASE_DIR", "").strip()
    base_ref = os.environ.get("SC_BASE_REF", "").strip()
    sarif_file = os.environ.get("SC_SARIF_FILE", "speccinch.sarif.json").strip() or "speccinch.sarif.json"
    fail_on_critical = os.environ.get("SC_FAIL_ON_CRITICAL", "true").strip().lower() == "true"
    write_summary = os.environ.get("SC_WRITE_SUMMARY", "true").strip().lower() == "true"

    root = pathlib.Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    baseline = load_baseline(root)

    if mode == "compare" and base_dir_arg:
        b_dir = (root / base_dir_arg).resolve() if not pathlib.Path(base_dir_arg).is_absolute() else pathlib.Path(base_dir_arg).resolve()
        h_dir = (root / path_arg).resolve() if not pathlib.Path(path_arg).is_absolute() else pathlib.Path(path_arg).resolve()
        pairs = collect_compare_pairs(b_dir, h_dir)
    else:
        pairs = collect_git_pairs(root, base_ref, path_arg)

    findings, matrix, folded = audit_pairs(pairs, baseline)
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    bump = "MAJOR" if (crit + high) > 0 else ("MINOR" if findings else "PATCH")
    verdict = "BLOCK" if crit > 0 else ("WARN" if findings else "PASS")

    sarif_path = pathlib.Path(sarif_file)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")

    summary_md = render_summary(verdict, bump, matrix, findings, folded)
    if write_summary:
        gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
        if gh_sum:
            with open(gh_sum, "a", encoding="utf-8") as fh:
                fh.write(summary_md)

    write_output("verdict", verdict)
    write_output("recommended-bump", bump)
    write_output("findings-count", str(len(findings)))
    write_output("critical-count", str(crit))
    write_output("sarif-file", str(sarif_path))

    print(f"SPECCINCH_VERDICT={verdict} SEMVER={bump} CONTRACTS={len(matrix)} FINDINGS={len(findings)} CRITICAL={crit} FOLDED={folded}")
    if fail_on_critical and crit > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
