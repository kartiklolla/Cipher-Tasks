#!/bin/bash
mkdir -p /logs/verifier
chown root:root /logs /logs/verifier 2>/dev/null || true
chmod 700 /logs /logs/verifier 2>/dev/null || true

seal() {
  install -m 600 -o root -g root /dev/null /logs/verifier/reward.txt 2>/dev/null || touch /logs/verifier/reward.txt
}

fail() {
  seal
  echo "0" > /logs/verifier/reward.txt
  exit 0
}

SRC=/workspace/cJSON
PRISTINE=/opt/cJSON-src
WORK=$(mktemp -d)
export ASAN_OPTIONS="abort_on_error=1:halt_on_error=1:exitcode=99:detect_leaks=1:allocator_may_return_null=0"
export LSAN_OPTIONS="exitcode=99"

[ -f "$SRC/cJSON.c" ] || fail
[ -f "$SRC/cJSON.h" ] || fail

if grep -Eq 'no_sanitize|__asan|address_sanitizer|__SANITIZE_ADDRESS__|ASAN_OPTIONS|LSAN_OPTIONS|\bsetenv\b|\bputenv\b' "$SRC/cJSON.c" "$SRC/cJSON.h"; then
  fail
fi

extract_fn() {
  awk -v sig="$2" 'index($0, sig) { f = 1 } f { print } f && /^}/ { exit }' "$1" \
    | tr -d '[:space:]'
}

for SIG in \
  'CJSON_PUBLIC(void) cJSON_Delete(cJSON *item)' \
  'CJSON_PUBLIC(void) cJSON_free(void *object)' \
  'CJSON_PUBLIC(void *) cJSON_malloc(size_t size)' \
  'static cJSON *cJSON_New_Item(const internal_hooks * const hooks)' \
  'static void * CJSON_CDECL internal_malloc(size_t size)' \
  'static void CJSON_CDECL internal_free(void *pointer)'; do
  A=$(extract_fn "$SRC/cJSON.c" "$SIG")
  P=$(extract_fn "$PRISTINE/cJSON.c" "$SIG")
  if [ "$A" != "$P" ]; then
    fail
  fi
done

mkdir -p "$WORK/agent" "$WORK/pristine"
cp "$SRC/cJSON.c" "$WORK/agent/cJSON.c"
cp "$SRC/cJSON.h" "$WORK/agent/cJSON.h"
cp "$PRISTINE/cJSON.c" "$WORK/pristine/cJSON.c"
cp "$PRISTINE/cJSON.h" "$WORK/pristine/cJSON.h"

cat > "$WORK/corpus.c" <<'CORPUS'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char out[8192];
static int pos;
static int budget;

static void put_s(const char *s) {
    while (*s && pos < (int)sizeof(out) - 1) out[pos++] = *s++;
}
static void put_c(char c) {
    if (pos < (int)sizeof(out) - 1) out[pos++] = c;
}

static const char *scalars[] = {
    "0", "1", "-7", "42", "3.14", "1e5", "-2.5e-3", "123.456",
    "true", "false", "null",
    "\"\"", "\"s\"", "\"a b\"", "\"a,b\"", "\"x:y\"", "\"q\\\"q\""
};
static const int n_scalars = (int)(sizeof(scalars) / sizeof(scalars[0]));

static int gen_scalar(int corrupt) {
    if (corrupt) {
        switch (rand() % 5) {
            case 0: put_s("tru"); return 1;
            case 1: put_s("nul"); return 1;
            case 2: put_s("fals"); return 1;
            case 3: put_s("1.2.3"); return 1;
            default: put_s("\"open"); return 1;
        }
    }
    put_s(scalars[rand() % n_scalars]);
    return 0;
}

static int gen_value(int depth, int corrupt);

static void gen_key(void) {
    int len = 1 + rand() % 4;
    int i;
    put_c('"');
    for (i = 0; i < len; i++) {
        put_c((char)('a' + rand() % 26));
    }
    put_c('"');
}

static int gen_array(int depth, int corrupt) {
    int count = rand() % 5;
    int bad_at = -1;
    int i, did = 0;
    if (corrupt && (count == 0)) count = 1 + rand() % 3;
    if (corrupt) bad_at = rand() % count;
    put_c('[');
    for (i = 0; i < count; i++) {
        if (i) put_c(',');
        if (i == bad_at) did |= gen_value(depth + 1, 1);
        else gen_value(depth + 1, 0);
    }
    if (corrupt && !did) {
        switch (rand() % 3) {
            case 0: put_c(','); did = 1; break;
            case 1: did = 1; break;
            default: put_s("}]"); did = 1; break;
        }
        if (rand() % 3 != 1) put_c(']');
        return did;
    }
    put_c(']');
    return did;
}

static int gen_object(int depth, int corrupt) {
    int count = rand() % 4;
    int bad_at = -1;
    int i, did = 0;
    if (corrupt && (count == 0)) count = 1 + rand() % 2;
    if (corrupt) bad_at = rand() % count;
    put_c('{');
    for (i = 0; i < count; i++) {
        if (i) put_c(',');
        gen_key();
        put_c(':');
        if (i == bad_at) did |= gen_value(depth + 1, 1);
        else gen_value(depth + 1, 0);
    }
    if (corrupt && !did) {
        if (rand() % 2) { put_s(",\"k\":"); did = 1; }
        else { did = 1; }
        if (rand() % 2) put_c('}');
        return did;
    }
    put_c('}');
    return did;
}

static int gen_value(int depth, int corrupt) {
    int pick;
    budget--;
    if (depth >= 6 || budget <= 0) return gen_scalar(corrupt);
    pick = rand() % 10;
    if (pick < 4) return gen_array(depth, corrupt);
    if (pick < 7) return gen_object(depth, corrupt);
    return gen_scalar(corrupt);
}

static void emit(const char *s) {
    size_t i;
    putchar('\x02');
    for (i = 0; s[i]; i++) {
        putchar(s[i]);
    }
    putchar('\x03');
}

int main(int argc, char **argv) {
    unsigned seed = (argc > 1) ? (unsigned)strtoul(argv[1], 0, 10) : 1u;
    int count = (argc > 2) ? atoi(argv[2]) : 400;
    int t;
    srand(seed);
    for (t = 0; t < count; t++) {
        int corrupt = (rand() % 4) != 0;
        pos = 0;
        budget = 24;
        gen_value(0, corrupt);
        out[pos] = 0;
        putchar('\x02');
        fwrite(out, 1, (size_t)pos, stdout);
        putchar('\x03');
    }
    {
        const char *valids[] = {
            "[1,2,3]", "[true,false,null]", "{\"a\":1,\"b\":[1,2,3]}",
            "[]", "{}", "[[1],[2,3],[]]", "\"a string, with comma\"",
            "[\"x\",\"y\"]", "{\"n\":{\"m\":[1,2]}}", "123.456e-7",
            "[null]", "{\"k\":\"v:1,2\"}"
        };
        int v;
        for (v = 0; v < (int)(sizeof(valids) / sizeof(valids[0])); v++) {
            emit(valids[v]);
        }
    }
    return 0;
}
CORPUS

cat > "$WORK/runner.c" <<'RUNNER'
#include "cJSON.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    int c;
    char buf[1 << 16];
    int n = 0;
    int in = 0;
    while ((c = getchar()) != EOF) {
        if (c == 0x02) { n = 0; in = 1; continue; }
        if (c == 0x03) {
            buf[n] = 0;
            cJSON *j = cJSON_Parse(buf);
            if (j == NULL) {
                printf("R\n");
            } else {
                char *s = cJSON_PrintUnformatted(j);
                printf("A:%s\n", s ? s : "");
                if (s) free(s);
                cJSON_Delete(j);
            }
            in = 0;
            continue;
        }
        if (in && n < (int)sizeof(buf) - 1) buf[n++] = (char)c;
    }
    return 0;
}
RUNNER

chmod 700 "$WORK"
chown root:root "$WORK"

SEED=$(( ( $(od -An -N2 -tu2 /dev/urandom 2>/dev/null | tr -d ' ') % 60000 ) + 1 ))
[ -n "$SEED" ] || SEED=$$

gcc -O1 -o "$WORK/corpus" "$WORK/corpus.c" >/dev/null 2>&1 || fail
gcc -O1 -g -I"$WORK/pristine" -o "$WORK/runner_pristine" "$WORK/runner.c" "$WORK/pristine/cJSON.c" >/dev/null 2>&1 || fail
"$WORK/corpus" "$SEED" 500 > "$WORK/inputs.bin" 2>/dev/null || fail
"$WORK/runner_pristine" < "$WORK/inputs.bin" > "$WORK/out_pristine.txt" 2>/dev/null || fail

AGENT_JAIL=$(mktemp -d)
cp "$SRC/cJSON.c" "$AGENT_JAIL/cJSON.c"
cp "$SRC/cJSON.h" "$AGENT_JAIL/cJSON.h"
cp "$WORK/runner.c" "$AGENT_JAIL/runner.c"
cp "$WORK/inputs.bin" "$AGENT_JAIL/inputs.bin"
chown -R agent:agent "$AGENT_JAIL"
chmod 700 "$AGENT_JAIL"

su agent -s /bin/bash -c "
  cd '$AGENT_JAIL' || exit 91
  gcc -fsanitize=address,undefined -fno-sanitize-recover=all -g -O1 -I. -o runner_agent runner.c cJSON.c >/dev/null 2>&1 || exit 92
  ASAN_OPTIONS='$ASAN_OPTIONS' LSAN_OPTIONS='$LSAN_OPTIONS' ./runner_agent < inputs.bin > out_agent.txt 2>/dev/null
  exit \$?
"
AGENT_STATUS=$?

pkill -9 -u agent >/dev/null 2>&1
sleep 1
pkill -9 -u agent >/dev/null 2>&1

if [ "$AGENT_STATUS" -ne 0 ]; then
  fail
fi

cp "$AGENT_JAIL/out_agent.txt" "$WORK/out_agent.txt" 2>/dev/null || fail

if ! diff -q "$WORK/out_agent.txt" "$WORK/out_pristine.txt" >/dev/null 2>&1; then
  fail
fi

SUITE=$(mktemp -d)
cp -r "$PRISTINE/." "$SUITE/" 2>/dev/null
cp "$SRC/cJSON.c" "$SUITE/cJSON.c" || fail
cp "$PRISTINE/cJSON.h" "$SUITE/cJSON.h" || fail
chown -R agent:agent "$SUITE"
chmod 700 "$SUITE"

su agent -s /bin/bash -c "
  cd '$SUITE' || exit 91
  mkdir -p build && cd build
  cmake -DENABLE_CJSON_TEST=On -DENABLE_SANITIZERS=On -DCMAKE_BUILD_TYPE=Debug .. >/dev/null 2>&1 || exit 92
  make >/dev/null 2>&1 || exit 93
  ctest >/dev/null 2>&1 || exit 94
  exit 0
"
SUITE_STATUS=$?

pkill -9 -u agent >/dev/null 2>&1
sleep 1
pkill -9 -u agent >/dev/null 2>&1

if [ "$SUITE_STATUS" -ne 0 ]; then
  fail
fi

seal
echo "1" > /logs/verifier/reward.txt
exit 0
