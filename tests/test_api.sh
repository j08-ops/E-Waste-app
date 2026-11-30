#!/usr/bin/env bash
set -euo pipefail

PORT=18089
DB_FILE="/tmp/ewaste_test_$$.db"
USER_COOKIES="/tmp/ewaste_user_cookies_$$.txt"
COL_COOKIES="/tmp/ewaste_col_cookies_$$.txt"
ADMIN_COOKIES="/tmp/ewaste_admin_cookies_$$.txt"
BASE="http://127.0.0.1:${PORT}"

cleanup() {
    if [[ -n "${SRV_PID:-}" ]]; then
        kill "$SRV_PID" 2>/dev/null || true
        wait "$SRV_PID" 2>/dev/null || true
    fi
    rm -f "$DB_FILE" "${DB_FILE}-wal" "${DB_FILE}-shm" "$USER_COOKIES" "$COL_COOKIES" "$ADMIN_COOKIES"
}
trap cleanup EXIT

BIN="${EWASTE_BIN:-./ewaste-portal}"
PROD_DB="/tmp/ewaste_prod_test_$$.db"
rm -f "$PROD_DB"
if EWASTE_PROD=1 EWASTE_DB="$PROD_DB" EWASTE_PORT="$PORT" "$BIN" >/dev/null 2>&1; then
    echo "FAIL: EWASTE_PROD=1 without EWASTE_ADMIN_PASS should refuse startup"
    rm -f "$PROD_DB"
    exit 1
fi
rm -f "$PROD_DB" "${PROD_DB}-wal" "${PROD_DB}-shm"
echo "PASS: Prod startup refused without EWASTE_ADMIN_PASS"

EWASTE_ADMIN_PASS="TestAdmin#99" EWASTE_DB="$DB_FILE" EWASTE_PORT="$PORT" "$BIN" >/tmp/ewaste_srv_$$.log 2>&1 &
SRV_PID=$!

for _ in $(seq 1 30); do
    if curl -sf "$BASE/api/health" >/dev/null; then
        break
    fi
    sleep 0.1
done

assert_eq() {
    local actual="$1" expected="$2" msg="$3"
    if [[ "$actual" != "$expected" ]]; then
        echo "FAIL: $msg (expected=$expected actual=$actual)"
        exit 1
    fi
    echo "PASS: $msg"
}

json_get() {
    python3 -c "import json,sys; d=json.load(sys.stdin); print(eval('d' + sys.argv[1]))" "$1"
}

echo "1. Register household user & verify"
REG_U=$(curl -sf -c "$USER_COOKIES" -X POST "$BASE/api/register" \
    -H "Content-Type: application/json" \
    -d '{"name":"Raj","email":"raj@test.com","phone":"9876543210","password":"Password123","role":"user","address":"Rohini Sec 18, Delhi"}')
U_CSRF=$(printf '%s' "$REG_U" | json_get "['csrf_token']")
U_CODE=$(printf '%s' "$REG_U" | json_get "['demo_verify_code']")

# Check unverified user blocked from creating pickup
HTTP_UNVER=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/pickups" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
    -d '{"category":"Laptop/PC","estimated_weight_kg":2.5,"pickup_address":"Rohini Sec 18, Delhi","pickup_lat":28.7,"pickup_lon":77.1}')
assert_eq "$HTTP_UNVER" "403" "Unverified user blocked from creating pickup"

# Check CSRF enforcement
HTTP_NOCSRF=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/verify" \
    -H "Content-Type: application/json" \
    -d "{\"code\":\"$U_CODE\"}")
assert_eq "$HTTP_NOCSRF" "403" "Missing CSRF token rejected"

# Check OTP brute-force lockout & resend
for attempt in 1 2 3 4; do
    HTTP_BADOTP=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/verify" \
        -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
        -d '{"code":"000000"}')
    assert_eq "$HTTP_BADOTP" "400" "Wrong OTP attempt $attempt rejected with 400"
done
HTTP_LOCKOTP=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/verify" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
    -d '{"code":"000000"}')
assert_eq "$HTTP_LOCKOTP" "429" "5th wrong OTP locks verification"

HTTP_OLDOTP=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/verify" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
    -d "{\"code\":\"$U_CODE\"}")
assert_eq "$HTTP_OLDOTP" "429" "Old OTP invalidated after lockout"

RESEND_U=$(curl -sf -b "$USER_COOKIES" -X POST "$BASE/api/verify/resend" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" -d '{}')
U_CODE=$(printf '%s' "$RESEND_U" | json_get "['demo_verify_code']")

curl -sf -b "$USER_COOKIES" -X POST "$BASE/api/verify" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
    -d "{\"code\":\"$U_CODE\"}" >/dev/null
echo "PASS: Household user verified after resend"

echo "2. Check geo bounding box & pickup creation"
HTTP_BADGEO=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/pickups" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
    -d '{"category":"Laptop/PC","estimated_weight_kg":2.5,"pickup_address":"Antarctica","pickup_lat":-75.0,"pickup_lon":0.0}')
assert_eq "$HTTP_BADGEO" "400" "Out-of-bounds coordinates rejected"

CREATE_P=$(curl -sf -b "$USER_COOKIES" -X POST "$BASE/api/pickups" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
    -d '{"category":"Laptop/PC","estimated_weight_kg":3.0,"pickup_address":"Rohini Sec 18, Delhi","pickup_lat":28.73,"pickup_lon":77.13,"notes":"Old ThinkPad"}')
PID=$(printf '%s' "$CREATE_P" | json_get "['id']")
echo "PASS: Created pickup #$PID"

echo "3. Register collector, verify, check role mismatch on login"
HTTP_ROLE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"raj@test.com","password":"Password123","role":"collector"}')
assert_eq "$HTTP_ROLE" "401" "Role mismatch rejected at login"

REG_C=$(curl -sf -c "$COL_COOKIES" -X POST "$BASE/api/register" \
    -H "Content-Type: application/json" \
    -d '{"name":"Vikram Recyclers","email":"vikram@test.com","phone":"9811122233","password":"Password123","role":"collector","service_area":"North Delhi"}')
C_CSRF=$(printf '%s' "$REG_C" | json_get "['csrf_token']")
C_CODE=$(printf '%s' "$REG_C" | json_get "['demo_verify_code']")
COL_ID=$(printf '%s' "$REG_C" | json_get "['user']['id']")

curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/verify" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF" \
    -d "{\"code\":\"$C_CODE\"}" >/dev/null

echo "4. Collector topup, open-feed redaction, accept, arrive, quote"
curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/wallet/topup" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF" \
    -d '{"amount_paise":200000}' >/dev/null

OPEN_ADDR=$(curl -sf -b "$COL_COOKIES" "$BASE/api/pickups?feed=open" | json_get "['pickups'][0]['pickup_address']")
assert_eq "$OPEN_ADDR" "Hidden until job accepted" "Open feed hides exact street address before accept"

curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID/accept" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF" -d '{}' >/dev/null
curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID/arrive" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF" -d '{}' >/dev/null

# Out-of-bounds quote check (min for Laptop/PC is 15000)
HTTP_LOWQUOTE=$(curl -s -o /dev/null -w "%{http_code}" -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID/quote" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF" \
    -d '{"actual_weight_kg":3.0,"quoted_amount_paise":500}')
assert_eq "$HTTP_LOWQUOTE" "400" "Below-minimum quote rejected"

QUOTE_RES=$(curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID/quote" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF" \
    -d '{"actual_weight_kg":3.2}')
QUOTED=$(printf '%s' "$QUOTE_RES" | json_get "['quoted_amount_paise']")
assert_eq "$QUOTED" "80000" "Auto-computed quote 3.2kg * 25000 = 80000 paise"

echo "5. Household approves quote & settles payout atomically"
curl -sf -b "$USER_COOKIES" -X POST "$BASE/api/pickups/$PID/settle" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" -d '{}' >/dev/null

# Double settle must fail
HTTP_DBL=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/pickups/$PID/settle" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" -d '{}')
assert_eq "$HTTP_DBL" "409" "Double payout blocked"

U_WAL=$(curl -sf -b "$USER_COOKIES" "$BASE/api/wallet" | json_get "['balance_paise']")
C_WAL=$(curl -sf -b "$COL_COOKIES" "$BASE/api/wallet" | json_get "['balance_paise']")
assert_eq "$U_WAL" "80000" "Household wallet credited 80000 paise"
assert_eq "$C_WAL" "120000" "Collector wallet debited to 120000 paise"

# Cooldown check on household withdrawal
HTTP_COOL=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" -X POST "$BASE/api/wallet/withdraw" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" \
    -d '{"amount_paise":10000,"destination":"raj@upi"}')
assert_eq "$HTTP_COOL" "423" "Withdrawal cooldown enforced"

echo "6. Complete pickup, rate collector, check admin overview"
curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID/complete" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF" -d '{}' >/dev/null
curl -sf -b "$USER_COOKIES" -X POST "$BASE/api/pickups/$PID/rate" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF" -d '{"rating":5}' >/dev/null

ADMIN_LOGIN=$(curl -sf -c "$ADMIN_COOKIES" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"admin@ewaste.local","password":"TestAdmin#99","role":"admin"}')
A_CSRF=$(printf '%s' "$ADMIN_LOGIN" | json_get "['csrf_token']")
SETTLED=$(curl -sf -b "$ADMIN_COOKIES" "$BASE/api/admin/overview" | json_get "['settled_paise']")
assert_eq "$SETTLED" "80000" "Admin overview shows settled volume"

echo "7. Path traversal protection check"
HTTP_TRAV=$(curl --path-as-is -s -o /dev/null -w "%{http_code}" "$BASE/../Makefile")
assert_eq "$HTTP_TRAV" "403" "Path traversal blocked"
HTTP_TRAV_ENC=$(curl --path-as-is -s -o /dev/null -w "%{http_code}" "$BASE/%2e%2e/Makefile")
assert_eq "$HTTP_TRAV_ENC" "403" "Encoded path traversal blocked"

echo "8. Case-insensitive email, password change & session revocation, admin rate update"
USER_COOKIES2="/tmp/ewaste_user_cookies2_$$.txt"
LOGIN2=$(curl -sf -c "$USER_COOKIES2" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"RAJ@TEST.COM","password":"Password123","role":"user"}')
U_CSRF2=$(printf '%s' "$LOGIN2" | json_get "['csrf_token']")
echo "PASS: Mixed-case email login succeeded"

PW_RES=$(curl -sf -b "$USER_COOKIES2" -X POST "$BASE/api/password" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF2" \
    -d '{"current_password":"Password123","new_password":"NewPassword456"}')
U_CSRF2_NEW=$(printf '%s' "$PW_RES" | json_get "['csrf_token']")
if [[ -z "$U_CSRF2_NEW" || "$U_CSRF2_NEW" == "$U_CSRF2" ]]; then
    echo "FAIL: Password change should rotate CSRF token"
    exit 1
fi
echo "PASS: Password change rotated session and CSRF token"
HTTP_REVOKED=$(curl -s -o /dev/null -w "%{http_code}" -b "$USER_COOKIES" "$BASE/api/me")
assert_eq "$HTTP_REVOKED" "401" "Old session revoked after password change"
rm -f "$USER_COOKIES2"

curl -sf -b "$ADMIN_COOKIES" -X POST "$BASE/api/admin/rates" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $A_CSRF" \
    -d '{"category":"Cables/Misc","rate_per_kg_paise":7500,"min_payout_paise":3000,"max_payout_paise":250000}' >/dev/null
echo "PASS: Admin rate update succeeded"

HTTP_CTYPE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/login" \
    -H "Content-Type: text/plain" \
    -d '{"email":"admin@ewaste.local","password":"TestAdmin#99","role":"admin"}')
assert_eq "$HTTP_CTYPE" "415" "Non-JSON Content-Type rejected (Login CSRF guard)"

HTTP_BIGINT=$(curl -s -o /dev/null -w "%{http_code}" -b "$ADMIN_COOKIES" -X POST "$BASE/api/admin/rates" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $A_CSRF" \
    -d '{"category":"Cables/Misc","rate_per_kg_paise":1e30,"min_payout_paise":3000,"max_payout_paise":250000}')
assert_eq "$HTTP_BIGINT" "400" "Out-of-range JSON int64 safely rejected"

RESEND_COOKIES="/tmp/ewaste_resend_cookies_$$.txt"
REG_R=$(curl -sf -c "$RESEND_COOKIES" -X POST "$BASE/api/register" \
    -H "Content-Type: application/json" \
    -d '{"name":"Resend Test","email":"resend@test.com","phone":"9876500000","password":"Password123","role":"user"}')
R_CSRF=$(printf '%s' "$REG_R" | json_get "['csrf_token']")
for n in 1 2 3; do
    HTTP_RS=$(curl -s -o /dev/null -w "%{http_code}" -b "$RESEND_COOKIES" -X POST "$BASE/api/verify/resend" \
        -H "Content-Type: application/json" -H "X-CSRF-Token: $R_CSRF" -d '{}')
    assert_eq "$HTTP_RS" "200" "OTP resend $n allowed"
done
HTTP_RSCAP=$(curl -s -o /dev/null -w "%{http_code}" -b "$RESEND_COOKIES" -X POST "$BASE/api/verify/resend" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $R_CSRF" -d '{}')
assert_eq "$HTTP_RSCAP" "429" "4th OTP resend capped at 429"
rm -f "$RESEND_COOKIES"

curl -sf -b "$ADMIN_COOKIES" -X POST "$BASE/api/admin/users/$COL_ID/verify" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $A_CSRF" \
    -d '{"verified":false}' >/dev/null
HTTP_SUSP=$(curl -s -o /dev/null -w "%{http_code}" -b "$COL_COOKIES" "$BASE/api/me")
assert_eq "$HTTP_SUSP" "401" "Suspending collector revokes active session"

HTTP_SUSP_LOGIN=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"vikram@test.com","password":"Password123","role":"collector"}')
assert_eq "$HTTP_SUSP_LOGIN" "403" "Suspended user blocked from logging in (cannot self-reverify)"

HTTP_ADM_SELF=$(curl -s -o /dev/null -w "%{http_code}" -b "$ADMIN_COOKIES" -X POST "$BASE/api/admin/users/1/verify" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $A_CSRF" \
    -d '{"verified":false}')
assert_eq "$HTTP_ADM_SELF" "403" "Admin account cannot be suspended via verify endpoint"

# Restore collector before prod topup test
curl -sf -b "$ADMIN_COOKIES" -X POST "$BASE/api/admin/users/$COL_ID/verify" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $A_CSRF" \
    -d '{"verified":true}' >/dev/null

echo "8b. Quote escrow, header parser hardening, and per-account login lockout"
# Re-login user with new password and create pickup for escrow test
USER_ESCROW="/tmp/ewaste_escrow_u_$$.txt"
LOGIN_E=$(curl -sf -c "$USER_ESCROW" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"raj@test.com","password":"NewPassword456","role":"user"}')
U_CSRF_E=$(printf '%s' "$LOGIN_E" | json_get "['csrf_token']")
PID2=$(curl -sf -b "$USER_ESCROW" -X POST "$BASE/api/pickups" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF_E" \
    -d '{"category":"Laptop/PC","estimated_weight_kg":4.0,"pickup_address":"Rohini Sec 18, Delhi","pickup_lat":28.73,"pickup_lon":77.13}' | json_get "['id']")

curl -sf -c "$COL_COOKIES" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"vikram@test.com","password":"Password123","role":"collector"}' >/dev/null
C_CSRF_E=$(curl -sf -b "$COL_COOKIES" "$BASE/api/me" | json_get "['csrf_token']")
curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID2/accept" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF_E" -d '{}' >/dev/null
curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID2/arrive" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF_E" -d '{}' >/dev/null
# Collector balance is 120000; quote 100000 -> leaves only 20000 unreserved
curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID2/quote" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF_E" \
    -d '{"actual_weight_kg":4.0}' >/dev/null
HTTP_DRAIN=$(curl -s -o /dev/null -w "%{http_code}" -b "$COL_COOKIES" -X POST "$BASE/api/wallet/withdraw" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF_E" \
    -d '{"amount_paise":50000,"destination":"vikram@upi"}')
assert_eq "$HTTP_DRAIN" "400" "Post-quote withdrawal of reserved balance blocked"

curl -sf -b "$USER_ESCROW" -X POST "$BASE/api/pickups/$PID2/reject" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF_E" -d '{}' >/dev/null
curl -sf -b "$COL_COOKIES" -X POST "$BASE/api/pickups/$PID2/cancel" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF_E" -d '{}' >/dev/null
curl -sf -b "$USER_ESCROW" -X POST "$BASE/api/pickups/$PID2/cancel" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $U_CSRF_E" -d '{}' >/dev/null
rm -f "$USER_ESCROW"
echo "PASS: Quote reservation released cleanly on reject"

# Parser hardening checks via Python raw socket
PARSER_RES=$(python3 - "$PORT" <<'PY'
import socket, sys
port = int(sys.argv[1])
def send_raw(payload):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(payload)
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.split(b"\r\n", 1)[0].decode("latin1")

r1 = send_raw(b"POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length:\r\n\r\n")
r2 = send_raw(b"POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length : 2\r\n\r\n{}")
hdrs = "".join(f"X-Pad-{i}: val\r\n" for i in range(66)).encode()
r3 = send_raw(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\n" + hdrs + b"\r\n")
print(f"{r1.split()[1]}|{r2.split()[1]}|{r3.split()[1]}")
PY
)
assert_eq "$PARSER_RES" "400|400|431" "HTTP parser rejects empty Content-Length, space-before-colon, and >64 headers"

# Per-account login lockout check
for i in 1 2 3 4 5; do
    HTTP_LF=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/login" \
        -H "Content-Type: application/json" \
        -d '{"email":"resend@test.com","password":"WrongPassword1","role":"user"}')
    assert_eq "$HTTP_LF" "401" "Failed login attempt $i returns 401"
done
HTTP_LLOCK=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"resend@test.com","password":"Password123","role":"user"}')
assert_eq "$HTTP_LLOCK" "429" "Account locked with 429 after 5 failed logins"

echo "9. Production mode topup block & trusted proxy IP checks"
kill "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true
SRV_PID=""

EWASTE_PROD=1 EWASTE_TRUST_PROXY=1 EWASTE_ADMIN_PASS="TestAdmin#99" EWASTE_DB="$DB_FILE" EWASTE_PORT="$PORT" "$BIN" >/tmp/ewaste_srv_$$.log 2>&1 &
SRV_PID=$!
for _ in $(seq 1 30); do
    if curl -sf "$BASE/api/health" >/dev/null; then
        break
    fi
    sleep 0.1
done

curl -sf -c "$COL_COOKIES" -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"vikram@test.com","password":"Password123","role":"collector"}' >/dev/null
C_CSRF2=$(curl -sf -b "$COL_COOKIES" "$BASE/api/me" | json_get "['csrf_token']")
HTTP_PRODTOP=$(curl -s -o /dev/null -w "%{http_code}" -b "$COL_COOKIES" -X POST "$BASE/api/wallet/topup" \
    -H "Content-Type: application/json" -H "X-CSRF-Token: $C_CSRF2" \
    -d '{"amount_paise":50000}')
assert_eq "$HTTP_PRODTOP" "403" "Collector self-topup blocked when EWASTE_PROD=1"

curl -sf -X POST "$BASE/api/login" \
    -H "Content-Type: application/json" -H "X-Real-IP: 198.51.100.99" -H "X-Forwarded-For: 1.2.3.4, 203.0.113.55" \
    -d '{"email":"admin@ewaste.local","password":"TestAdmin#99","role":"admin"}' >/dev/null
LOG_IP=$(curl -sf -b "$ADMIN_COOKIES" "$BASE/api/admin/audit" | json_get "['audit'][0]['ip']")
assert_eq "$LOG_IP" "203.0.113.55" "Trusted proxy prefers rightmost X-Forwarded-For hop over X-Real-IP"

rm -f /tmp/ewaste_srv_$$.log
echo "ALL TESTS PASSED"
