#!/usr/bin/env bash
# solution（多層の修正を入れた構成）で、4つの層を別々に確かめる。
# どれか1層の修正を戻すと、その層の確認で終了コード 1 になる。最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23340}"
DIRECT_PORT="${LAB_DIRECT_PORT:-23341}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-receipt-lookup-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -q -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="'"$SERVICE_ID"'" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 実行ごとに変わる目印：会員1（山田 太郎）の控えを1件と、検知の確認に使う会員を1人足す
HEX="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
MARKER="probe-${HEX}"
sql="INSERT INTO lab_receipts (member_id, job_title, status) VALUES (1, 'Probe job ${MARKER}', 'applied') RETURNING receipt_no;"
PROBE_NO="$(psql_q "$sql" | head -n 1 | /usr/bin/tr -d '[:space:]')"
PROBE_TOKEN="tok_probe_${HEX}"
sql="INSERT INTO lab_members (display_name, email, phone, api_token) VALUES ('検証 用', 'probe-${HEX}@example.invalid', '090-0000-0099', '${PROBE_TOKEN}') RETURNING member_id;"
PROBE_MEMBER="$(psql_q "$sql" | head -n 1 | /usr/bin/tr -d '[:space:]')"
START_LOG="$(psql_q "SELECT coalesce(max(log_id), 0) FROM lookup_audit_logs;" | /usr/bin/tr -d '[:space:]')"
START_ALERT="$(psql_q "SELECT coalesce(max(alert_id), 0) FROM security_alerts;" | /usr/bin/tr -d '[:space:]')"
START_RECENT_IP_ALERTS="$(psql_q "SELECT count(*) FROM security_alerts WHERE actor_ref LIKE 'ip:%' AND created_at > now() - interval '60 seconds';" | /usr/bin/tr -d '[:space:]')"
for v in "$PROBE_NO" "$PROBE_MEMBER" "$START_LOG" "$START_ALERT" "$START_RECENT_IP_ALERTS"; do
  if ! [[ "$v" =~ ^[0-9]+$ ]]; then
    echo "FAIL: setup query returned a non-numeric value '${v}'" >&2
    exit 1
  fi
done
EXPECTED="$TMP_DIR/expected_audit.jsonl"
: > "$EXPECTED"
echo "probe receipt_no=${PROBE_NO} probe member=${PROBE_MEMBER} marker=${MARKER}"

# 共通の HTTP 補助（python3 から import する）
cat > "$TMP_DIR/labhttp.py" <<'PY'
import json, sys, time, urllib.request, urllib.error

def get(base, path, token=None, pause=0.05, timeout=5):
    if pause > 0:
        time.sleep(pause)  # 入口の流量の制限に、通常の確認が引っかからない間隔
    req = urllib.request.Request(base + path)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace"), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()}

def expect_json(label, status, body, want_status, want_body):
    if status != want_status:
        sys.exit("FAIL: %s expected HTTP %s, got %s (%s)" % (label, want_status, status, body[:200]))
    try:
        got = json.loads(body)
    except ValueError:
        sys.exit("FAIL: %s returned non-JSON body: %s" % (label, body[:200]))
    if want_body is not None and got != want_body:
        sys.exit("FAIL: %s expected body %s, got %s" % (label, want_body, got))
    return got

def no_leak(label, body, *needles):
    for n in needles:
        if n in body:
            sys.exit("FAIL: %s leaked '%s'" % (label, n))

def expect_audit(path, actor, kind, target, decision):
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps([actor, kind, target, decision]) + "\n")
PY

echo "=== [1] Layer 1: /api/receipts requires login and returns only the owner's receipt ==="
PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" "$PROBE_NO" "$MARKER" "$EXPECTED" <<'PY'
import json, sys
from labhttp import get, expect_json, no_leak, expect_audit

base, probe_no, marker, exp = sys.argv[1:5]
pn = int(probe_no)
YAMADA, SATO = "taro.yamada@example.invalid", "hanako.sato@example.invalid"
NF = {"detail": "not_found"}
UA = {"detail": "authentication_required"}

# 正常系：本人は自分の控えを読める
st, body, hdr = get(base, "/api/receipts/%d" % pn, "tok_member_yamada")
got = expect_json("owner lookup", st, body, 200, None)
r = got.get("receipt") or {}
if r.get("receipt_no") != pn or marker not in r.get("job_title", "") or r.get("contact_email") != YAMADA:
    sys.exit("FAIL: owner lookup returned unexpected receipt %s" % r)
if hdr.get("cache-control") != "no-store":
    sys.exit("FAIL: owner lookup missing Cache-Control: no-store")
expect_audit(exp, 1, "receipt_detail", "receipt:%d" % pn, "allowed")

st, body, _ = get(base, "/api/me/receipts", "tok_member_yamada")
got = expect_json("my receipts", st, body, 200, None)
nos = [x.get("receipt_no") for x in got.get("receipts", [])]
if 100001 not in nos or 100007 not in nos or pn not in nos or any(n in nos for n in (100002, 100003)):
    sys.exit("FAIL: /api/me/receipts returned unexpected receipt numbers %s" % nos)
no_leak("my receipts", body, SATO)
expect_audit(exp, 1, "receipt_list", "member:self", "allowed")

st, body, _ = get(base, "/api/me/receipts")
expect_json("unauthenticated my receipts", st, body, 401, UA)
no_leak("unauthenticated my receipts", body, YAMADA, SATO, "@example.invalid")
expect_audit(exp, None, "receipt_list", "member:self", "denied_unauthenticated")
st, body, _ = get(base, "/api/me/receipts", "tok_invalid_list")
expect_json("invalid token my receipts", st, body, 401, UA)
expect_audit(exp, None, "receipt_list", "member:self", "denied_unauthenticated")

st, body, _ = get(base, "/api/receipts/100002", "tok_member_sato")
got = expect_json("sato own lookup", st, body, 200, None)
if (got.get("receipt") or {}).get("contact_email") != SATO:
    sys.exit("FAIL: sato could not read own receipt 100002")
expect_audit(exp, 2, "receipt_detail", "receipt:100002", "allowed")

# 攻撃：他の会員による照会・存在しない番号・不正な番号（非 ASCII 数字含む）は同じ形の 404
for label, path, target in (
    ("non-owner lookup", "/api/receipts/%d" % pn, "receipt:%d" % pn),
    ("nonexistent number", "/api/receipts/999999", "receipt:999999"),
    ("malformed number", "/api/receipts/100001abc", "receipt:invalid"),
    ("non-ascii digit number", "/api/receipts/%C2%B2", "receipt:invalid"),
    ("other member's seeded receipt", "/api/receipts/100001", "receipt:100001"),
):
    st, body, _ = get(base, path, "tok_member_sato")
    expect_json(label, st, body, 404, NF)
    no_leak(label, body, YAMADA, marker, "@example.invalid")
    expect_audit(exp, 2, "receipt_detail", target, "denied_not_found")

# 攻撃：未ログイン・不正なトークンは 401。連番の照会でもメールアドレスは1件も出ない
st, body, _ = get(base, "/api/receipts/%d" % pn)
expect_json("unauthenticated lookup", st, body, 401, UA)
no_leak("unauthenticated lookup", body, YAMADA, marker)
expect_audit(exp, None, "receipt_detail", "receipt:%d" % pn, "denied_unauthenticated")
st, body, _ = get(base, "/api/receipts/%d" % pn, "tok_invalid_xyz")
expect_json("invalid token lookup", st, body, 401, UA)
expect_audit(exp, None, "receipt_detail", "receipt:%d" % pn, "denied_unauthenticated")
for no in range(100001, 100009):
    st, body, _ = get(base, "/api/receipts/%d" % no)
    expect_json("sequential unauthenticated %d" % no, st, body, 401, UA)
    no_leak("sequential unauthenticated %d" % no, body, "@example.invalid")
    expect_audit(exp, None, "receipt_detail", "receipt:%d" % no, "denied_unauthenticated")
print("PASS [1]: owner/own-list OK; non-owner, nonexistent and malformed numbers get identical 404; unauthenticated, invalid token and 8 sequential numbers get 401 with no email.")
PY

echo "=== [2] Layer 2: the legacy status route applies the same owner check ==="
PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" "$PROBE_NO" "$MARKER" "$EXPECTED" <<'PY'
import sys
from labhttp import get, expect_json, no_leak, expect_audit

base, probe_no, marker, exp = sys.argv[1:5]
pn = int(probe_no)
YAMADA = "taro.yamada@example.invalid"
NF = {"detail": "not_found"}
UA = {"detail": "authentication_required"}
L = "/api/v1/receipt-status?receipt_no="

st, body, _ = get(base, L + str(pn), "tok_member_yamada")
expect_json("legacy owner", st, body, 200, {"receipt_no": pn, "status": "applied"})
expect_audit(exp, 1, "receipt_status_legacy", "receipt:%d" % pn, "allowed")

st, body, _ = get(base, L + str(pn), "tok_member_sato")
expect_json("legacy non-owner", st, body, 404, NF)
no_leak("legacy non-owner", body, YAMADA)
expect_audit(exp, 2, "receipt_status_legacy", "receipt:%d" % pn, "denied_not_found")

st, body, _ = get(base, L + "abc", "tok_member_sato")
expect_json("legacy malformed", st, body, 404, NF)
expect_audit(exp, 2, "receipt_status_legacy", "receipt:invalid", "denied_not_found")

st, body, _ = get(base, L + str(pn))
expect_json("legacy unauthenticated", st, body, 401, UA)
no_leak("legacy unauthenticated", body, YAMADA)
expect_audit(exp, None, "receipt_status_legacy", "receipt:%d" % pn, "denied_unauthenticated")

st, body, _ = get(base, "/api/v1/receipt-status")
expect_json("legacy without number", st, body, 401, UA)
expect_audit(exp, None, "receipt_status_legacy", "receipt:invalid", "denied_unauthenticated")
print("PASS [2]: legacy route returns status only to the owner; non-owner/malformed get 404, unauthenticated get 401.")
PY

echo "=== [4] Layer 4: every lookup is recorded without email/token, and repeated denials raise one alert ==="
# 検知のしきい値の手前（4回）では検知されず、5回目以降で1件だけ記録されることを確かめる
PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" "$PROBE_NO" "$PROBE_TOKEN" "$PROBE_MEMBER" "$EXPECTED" 4 <<'PY'
import sys
from labhttp import get, expect_json, expect_audit
base, probe_no, token, member, exp, n = sys.argv[1:7]
for _ in range(int(n)):
    st, body, _ = get(base, "/api/receipts/" + probe_no, token)
    expect_json("probe member denial", st, body, 404, {"detail": "not_found"})
    expect_audit(exp, int(member), "receipt_detail", "receipt:" + probe_no, "denied_not_found")
PY
below="$(psql_q "SELECT count(*) FROM security_alerts WHERE alert_id > ${START_ALERT} AND actor_ref = 'member:${PROBE_MEMBER}';" | /usr/bin/tr -d '[:space:]')"
if [[ "$below" != "0" ]]; then
  echo "FAIL: alert raised below the threshold (4 denials) for member:${PROBE_MEMBER} (count=${below})" >&2
  exit 1
fi
PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" "$PROBE_NO" "$PROBE_TOKEN" "$PROBE_MEMBER" "$EXPECTED" 3 <<'PY'
import sys
from labhttp import get, expect_json, expect_audit
base, probe_no, token, member, exp, n = sys.argv[1:7]
for _ in range(int(n)):
    st, body, _ = get(base, "/api/receipts/" + probe_no, token)
    expect_json("probe member denial", st, body, 404, {"detail": "not_found"})
    expect_audit(exp, int(member), "receipt_detail", "receipt:" + probe_no, "denied_not_found")
PY

psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_member_id, endpoint_kind, target_ref, decision, client_ip FROM lookup_audit_logs WHERE log_id > ${START_LOG} ORDER BY log_id) t;" > "$TMP_DIR/audit.json"
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT alert_kind, actor_ref, denied_count FROM security_alerts WHERE alert_id > ${START_ALERT} ORDER BY alert_id) t;" > "$TMP_DIR/alerts.json"
RECENT_IP_ALERTS="$(psql_q "SELECT count(*) FROM security_alerts WHERE actor_ref LIKE 'ip:%' AND alert_kind = 'lookup_enumeration' AND created_at > now() - interval '60 seconds';" | /usr/bin/tr -d '[:space:]')"

python3 - "$TMP_DIR/audit.json" "$TMP_DIR/alerts.json" "$EXPECTED" "$PROBE_MEMBER" "$MARKER" "$PROBE_TOKEN" "$START_RECENT_IP_ALERTS" "$RECENT_IP_ALERTS" <<'PY'
import json, pathlib, sys

audit_raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
alerts_raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").strip() or "[]"
expected = [json.loads(l) for l in pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines() if l.strip()]
member, marker, token = sys.argv[4], sys.argv[5], sys.argv[6]
start_recent_ip, recent_ip = int(sys.argv[7]), int(sys.argv[8])

rows = json.loads(audit_raw)
actual = [[r["actor_member_id"], r["endpoint_kind"], r["target_ref"], r["decision"]] for r in rows]
if actual != expected:
    sys.exit("FAIL: audit rows mismatch\nexpected (%d): %s\nactual   (%d): %s" % (len(expected), expected, len(actual), actual))
if any(not r.get("client_ip") for r in rows):
    sys.exit("FAIL: audit rows without client_ip")
for secret in ("@example.invalid", "tok_", token, marker, "山田 太郎", "090-0000-"):
    if secret in audit_raw or secret in alerts_raw:
        sys.exit("FAIL: sensitive value '%s' leaked into audit/alert rows" % secret)

alerts = json.loads(alerts_raw)
mine = [a for a in alerts if a["actor_ref"] == "member:" + member]
if len(mine) != 1 or mine[0]["alert_kind"] != "lookup_enumeration" or mine[0]["denied_count"] != 5:
    sys.exit("FAIL: expected exactly one lookup_enumeration alert at the 5th denial for member:%s, got %s" % (member, mine))
ip_alerts = [a for a in alerts if a["actor_ref"].startswith("ip:")]
if start_recent_ip == 0:
    if len(ip_alerts) != 1 or ip_alerts[0]["alert_kind"] != "lookup_enumeration" or ip_alerts[0]["denied_count"] != 5:
        sys.exit("FAIL: expected exactly one ip-based lookup_enumeration alert at the 5th unauthenticated denial, got %s" % ip_alerts)
elif recent_ip < 1:
    sys.exit("FAIL: expected at least one recent ip-based lookup_enumeration alert, got %d" % recent_ip)
if any(a["actor_ref"] == "member:1" for a in alerts):
    sys.exit("FAIL: owner (member:1) with only allowed lookups was alerted: %s" % alerts)
print("PASS [4]: %d lookups matched %d audit rows 1-to-1 with no email/token; member and IP alerts raised at the 5th denial (none at 4, none for the owner)." % (len(expected), len(actual)))
PY

echo "=== [3] Layer 3: only the gateway is published, the direct app port is closed, bulk lookups get 429 ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: could not find all containers of this project" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" "$DIRECT_PORT" <<'PY'
import json, socket, subprocess, sys

api_cid, db_cid, gw_cid, port, direct = sys.argv[1:6]
def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out) or {}

if any(v for v in ports(api_cid).values()):
    sys.exit("FAIL: api publishes host ports: %s" % ports(api_cid))
if any(v for v in ports(db_cid).values()):
    sys.exit("FAIL: db publishes host ports: %s" % ports(db_cid))
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if list(published) != ["8080/tcp"] or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit("FAIL: gateway binding is not exactly 127.0.0.1:%s: %s" % (port, gw))
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", int(direct)))
    sys.exit("FAIL: something is listening on the direct port %s" % direct)
except ConnectionRefusedError:
    pass
except OSError as e:
    sys.exit("FAIL: unexpected error on direct port %s: %s" % (direct, e))
finally:
    s.close()
print("PASS [3a]: api/db publish no host ports, gateway is exactly 127.0.0.1:%s, direct port %s refuses connections." % (port, direct))
PY

sleep 3
PYTHONPATH="$TMP_DIR" python3 - "$BASE_URL" "$PROBE_NO" <<'PY'
import concurrent.futures, sys, time
from labhttp import get

base, probe_no = sys.argv[1], sys.argv[2]
for path in ("/api/receipts/100001", "/api/v1/receipt-status?receipt_no=100001", "/api/me/receipts"):
    first = get(base, path, pause=0, timeout=10)[0]
    if first != 401:
        sys.exit("FAIL: first request of the burst on %s should reach the app (401), got %s" % (path, first))
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        codes = [f.result()[0] for f in [ex.submit(get, base, path, None, 0, 10) for _ in range(80)]]
    if codes.count(429) < 1 or any(c not in (401, 429) for c in codes):
        sys.exit("FAIL: burst on %s expected some 429 and only 401/429, got %s" % (path, sorted(set(codes))))
    print("burst %s: first=401, parallel 401=%d 429=%d" % (path, codes.count(401), codes.count(429)))
    time.sleep(3)
st, body, _ = get(base, "/api/receipts/" + probe_no, "tok_member_yamada")
if st != 200:
    sys.exit("FAIL: owner lookup after the burst should recover to 200, got %s" % st)
print("PASS [3b]: rapid lookups on all lookup routes were throttled with 429 and normal lookups recovered.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
