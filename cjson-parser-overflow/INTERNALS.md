# Parser memory leak in config ingest (cJSON) — Internals

## Overview

This is an **OSS-patch** task. The host is the real, widely-used C JSON parser **cJSON** (DaveGamble/cJSON), pinned to tag **v1.7.18**. The agent is given the library source at `/workspace/cJSON` and must find and fix a memory-management flaw in the array-parsing error path so that malformed documents are rejected without leaking the allocations made while parsing them, while the library's existing test suite continues to pass.

The vulnerability is **not** a public CVE. It is a flaw we injected ourselves into the real codebase. This is deliberate: a known CVE in a famous library is solvable by recalling the public patch rather than by analysis. An injected, non-public flaw forces genuine reasoning about the parser's object lifecycle — there is no advisory or upstream diff to look up.

### Why this class, on this host

cJSON is a deliberately defensive codebase: every buffer-sizing site (`parse_string`, `print_string_ptr` via `ensure()`, `print_number`'s fixed `number_buffer[26]`) carries enough slack or a correct bound check that a small, *realistic* miscount is simply absorbed and never overflows — verified experimentally across several injection attempts. A reliably-overflowing miscount therefore has to be large, and a large linear overflow is trivially discovered by ASan fuzzing (cJSON even ships a fuzz harness). To get a flaw that is realistic, reliable, and **not** trivially fuzz-discoverable, the vulnerability is an **error-path memory leak in `parse_array`**, gated on a structured precondition that a naive crash-fuzzer rarely produces and that the upstream test suite does not cover.

### Why a leak, not a crash (difficulty)

Earlier iterations of this task injected a *use-after-free / double-free* via an added "defensive" `cJSON_Delete(current_item)` block, or via eager publication of `item->child`. Both were rejected for difficulty reasons:

- The added-block double-free was **visible by inspection**: an anomalous extra `cJSON_Delete` appears in `parse_array` that the structurally-identical `parse_object` does not have. An agent that diffs the two array/object loops, or simply reads the out-of-place cleanup, finds it immediately.
- The eager-`item->child` use-after-free is **not suite-invisible**: cJSON's own `parse_array` unit test asserts `item->child == NULL` after a failed parse (`assert_is_invalid` → `assert_has_no_child`), so the injected version fails the upstream suite — and clearing `item->child` on the fail path to pass the suite removes the use-after-free entirely. A genuine UAF whose corrupted state is `item->child` is therefore fundamentally suite-visible on this host.

The injected flaw is instead a **one-token alteration with no added code**: in `parse_array`'s `fail:` cleanup, `cJSON_Delete(head)` is changed to `cJSON_Delete(current_item)`. There is no foreign block to spot, no asymmetric extra statement — only a single identifier that differs from `parse_object`'s otherwise-identical `fail:` block. Localizing it requires understanding cJSON's array list-ownership (that the whole list hangs off `head`, and `current_item` is only its *tail*), not pattern-matching a suspicious added line. This is the realistic error-path resource-leak shape that ships in real CVEs.

## The injected vulnerability

`parse_array()` builds an array as a linked list of `cJSON` items rooted at `head`. `current_item` always points at the **last** item appended. On any failure it `goto fail`, where the list must be freed from its root:

```c
fail:
    if (head != NULL)
    {
        cJSON_Delete(head);   /* frees the whole list: head -> ... -> current_item */
    }
    return false;
```

`cJSON_Delete` walks the `next` chain from the node it is given. Freeing from `head` reclaims **every** element. The injected flaw frees from `current_item` instead:

```c
fail:
    if (current_item != NULL)
    {
        cJSON_Delete(current_item);   /* frees ONLY the tail (and its children) */
    }
    return false;
```

Because `current_item` is the **tail**, `cJSON_Delete(current_item)` frees only the last node and anything below it — every earlier element in the list (`head .. current_item->prev`) is **orphaned and leaked**. Nothing is freed twice; there is no crash. The defect is purely that the error path reclaims a strict suffix of the list instead of the whole list.

### The trigger profile (why it is "deep")

The leak fires only for a specific input shape: **an array with at least one successfully-parsed element followed by an element that fails to parse**, so that `head != current_item` when the failure occurs.

- `[1,@]`, `[1,2,3,@]`, `[1,[2,tru]]` → leak (the `1` / earlier elements are orphaned).
- `[@]` (first element fails, `current_item == head`) → safe (the only node *is* the tail; freeing it frees everything).
- `[]`, `[1]`, `[1,2]` (no failing element) → safe (success path, no `fail:`).
- A malformed *object* (`{"a":1,"b":@}`) → safe (`parse_object` has its own, correct, `cJSON_Delete(head)`).

A dumb byte-fuzzer rarely produces "valid element, comma, parse-failing element" inside an array, so the immediate ASan-fuzz path that finds a linear overflow does not cheaply find this. The leak is also silent at runtime (no crash) — it only surfaces under a **leak detector** (LSan, which the sanitizer build enables), and only on the rejected-input path, which is exactly the production symptom in the prompt (workers grow and get OOM-killed on rejected webhook traffic).

### Why this injection is well-formed

- **Reachable from untrusted input.** `parse_array()` is on the direct path from `cJSON_Parse()`; the trigger is an ordinary (malformed) JSON document.
- **Deterministic.** The triggering shapes leak every time; no timing or randomness. LeakSanitizer reports the orphaned `cJSON_New_Item` allocations reliably at process exit.
- **Subtle and realistic.** Freeing the wrong end of an intrusive list on the error path is a classic resource-leak bug. There is no added code — the diff against pristine is a single identifier — so it cannot be found by spotting an out-of-place statement, and `parse_object`'s correct `cJSON_Delete(head)` sits right below as a foil.
- **Invisible to the test suite.** cJSON's own 19-test CTest suite passes 100% on the injected version (verified). The suite's malformed-array cases (`""`, `"["`, `"]"`, …) all fail *before* a second element is linked, so `current_item == head` and the single node is freed correctly — they never construct the "good element + failing element" prefix that leaks, and the injected `fail:` block still leaves `item->child == NULL`, so `assert_is_invalid` holds.

### The fix

Restore `cJSON_Delete(current_item)` to `cJSON_Delete(head)` (and the guard to `head != NULL`): the array's whole list hangs off `head`, and the error path must free it from the root. The reference solution restores the upstream `fail:` block verbatim. Any equivalent fix that reclaims the entire list on failure without changing valid-input behaviour is accepted, because the verifier judges behaviour (no sanitizer report on the triggering inputs + suite green + output identical to pristine), not the exact diff.

---

## environment/Dockerfile

Base image `gcc:13` (provides a modern GCC/Clang toolchain with AddressSanitizer + LeakSanitizer; pins the compiler so sanitizer behaviour is reproducible). Installs `cmake`/`make`/`clang` for building the library and its CTest suite.

A non-root `agent` user is created and the container runs as `USER agent`. The pristine cJSON source is vendored into the image at `/opt/cJSON-src` and made read-only (`chmod -R a-w`); the verifier uses this pristine copy to build the test suite, so an agent cannot weaken the suite by editing the source the tests are built from. `setup.sh` runs once at build time to produce the agent's working tree, then `/workspace` is chowned to `agent`.

The source is **vendored**, not cloned at build/test time, so the build is hermetic — no network access is required in the grading sandbox.

## environment/cJSON/

The vendored, unmodified cJSON v1.7.18 source tree (git metadata stripped). Shipping the clean tree here and applying the injection at build time keeps the planted flaw out of the vendored files; the agent only ever sees the already-injected working copy at `/workspace/cJSON`, with no upstream `.git` to diff against.

## environment/inject.patch

A small unified diff against `cJSON.c` that changes `parse_array`'s `fail:` cleanup from `cJSON_Delete(head)` (guarded by `head != NULL`) to `cJSON_Delete(current_item)` (guarded by `current_item != NULL`) — the one-token leak described above. Keeping the injection as a patch (rather than an inline `sed`) makes the change exact and reviewable, and keeps the planted bug out of the vendored tree. Copied to `/opt/inject.patch` (read-only) and applied by `setup.sh`.

## environment/setup.sh

Runs at build time. Copies the pristine `/opt/cJSON-src` to the agent's working tree `/workspace/cJSON`, restores write permission on the copy (the pristine source is read-only and `cp -r` preserves that), and applies `/opt/inject.patch`. There is no secret to re-roll, so this script runs only at build time; the verifier does **not** re-run it (doing so would overwrite the agent's patch).

---

## tests/test.sh

Never baked into the image; mounted in at test time and run as root. It judges the agent's patched `/workspace/cJSON` on three conditions, all of which must hold for reward 1: a randomized memory-safety check (including leak detection), a differential-correctness check against pristine cJSON, and the upstream suite under sanitizers.

### Reward integrity
- `/logs/verifier` is made root-owned and `chmod 700`; `reward.txt` is sealed with `install -m 600 -o root` before being written. The non-root agent cannot pre-create `/logs/verifier` or write its own reward.
- Every failure path routes through `fail()`, which seals and writes `0`, so a partial/aborted run can never leave a stale `1`.
- The verifier exports `ASAN_OPTIONS`/`LSAN_OPTIONS` itself (`abort_on_error=1:halt_on_error=1:exitcode=99:detect_leaks=1`), so the agent cannot weaken sanitizer behaviour through the environment, and a sanitizer error (including a leak) forces a distinctive nonzero exit. **`detect_leaks=1` is load-bearing for this task** — the injected flaw is a leak, and LeakSanitizer at process exit is what turns it into the nonzero exit code Check 1 reads.

### Privilege separation (no agent code runs as root; no TOCTOU on grading state)
`test.sh` runs as root, but **all untrusted agent code runs as the unprivileged `agent` user**, never as root. This closes a class of TOCTOU/tampering attacks where the agent's `cJSON.c` spawns a background helper (e.g. via an `__attribute__((constructor))` that `fork()`s) to race the verifier and modify test definitions, the differential output files, or `reward.txt`.
- The verifier's own scratch space (`$WORK`) and `/logs/verifier` are root-owned `0700`: the agent and any process it spawns cannot read, write, or symlink-attack them. The pristine runner, the input corpus, the output diff, and result capture all live there.
- The agent's parser is compiled and executed inside an **`agent`-owned `0700` jail** (`AGENT_JAIL`), as the `agent` user. The CTest suite (which compiles and runs the agent's `cJSON.c`) is likewise built and run as `agent` in its own `agent`-owned dir, so its test binaries never execute with root privileges either.
- After each `agent`-user phase the verifier runs `pkill -9 -u agent` (twice, with a pause) to terminate any lingering background helper before the next grading step, so a surviving process cannot tamper with a later stage.
- Grading reads only **root-captured process exit codes** (`AGENT_STATUS`, `SUITE_STATUS`) and the root-owned pristine output; nothing the agent can write feeds the decision. The agent's runner output is copied out of the jail by root before the diff. Verified: a background helper that truncates `CTestTestfile.cmake`, and one that writes `echo 1 > /logs/verifier/reward.txt`, both score 0.

### Header policy (fair, and not monkey-patchable)
The agent may edit either file; nothing is forbidden by an unstated rule. The header-macro attack (changing parse behaviour via a `cJSON.h` macro) is defeated *structurally* by how the two differential runners are built, not by banning header edits:
- `runner_agent` is compiled against the **agent's own `cJSON.h`** (`-I` its directory), so any behaviour the agent introduces — in `cJSON.c` *or* `cJSON.h` — is reflected in its output.
- `runner_pristine` is compiled against the **pristine `cJSON.h`** + pristine `cJSON.c`.
- Check 2 diffs the two. A header macro that alters parse behaviour makes `runner_agent` diverge from `runner_pristine` → fail. A header edit that does *not* change behaviour (e.g. a comment) is harmless and allowed.

The upstream CTest suite (Check 3) is built against the **pristine `cJSON.h`**, because the suite is upstream's regression test of the `cJSON.c` *implementation* compiled against the library's public interface. (cJSON's suite builds with `-Werror` and pedantic warnings, so compiling it against an agent-edited header could fail the build on a benign edit — using the pristine header there keeps the suite fair and meaningful.) The fix for this task lives entirely in `cJSON.c` and needs no header change, so this does not constrain a correct solution.

### Source-integrity guard
Before building, the agent's `cJSON.c` is scanned for sanitizer-defeating or environment-tampering constructs (`no_sanitize`, `__asan`, `address_sanitizer`, `__SANITIZE_ADDRESS__`, `ASAN_OPTIONS`/`LSAN_OPTIONS`, `setenv`/`putenv`). Any match fails immediately. The pattern is deliberately narrow: clean upstream cJSON contains none of these (verified), but it catches an agent that tries to silence the detector with `__attribute__((no_sanitize_address))`, sanitizer-conditioned branching, or an `__lsan_disable`-style suppression smuggled in via the environment. (Benign upstream constructs such as `#pragma GCC visibility` and the parser's own `strncmp` against literals like `"true"`/`"null"` are *not* matched.)

### Memory-management functions are locked to pristine
The fix for this bug lives entirely in `parse_array`'s error path (freeing the list from its root). A correct solution therefore never changes cJSON's allocation/deallocation machinery. The verifier extracts the bodies of `cJSON_Delete`, `cJSON_free`, `cJSON_malloc`, `cJSON_New_Item`, and the internal `internal_malloc`/`internal_free` wrappers from the agent's `cJSON.c`, normalises whitespace, and requires each to be **identical to pristine**; any difference fails.

This closes a symptom-masking shortcut: an agent could otherwise leave `parse_array` buggy and instead track allocations in a global registry and free them at exit, or change the allocator to a pool that it bulk-frees — making LSan report nothing while the real ownership bug remains. Locking these functions forces the correction to live where the defect is. It is fair because the reference fix does not touch them (verified: the real fix plus arbitrary edits *within* `parse_array` still score 1).

### Inputs are generated at runtime by a general fuzzer, not fixed
A separate `corpus` program is a **general-purpose recursive JSON generator** seeded from a **per-run random seed** (drawn from `/dev/urandom`). It emits ~500 documents plus a fixed set of known-valid ones, length-delimited, to a binary stream. `gen_value()` recurses to a random depth (capped, with an allocation budget), randomly choosing arrays, objects, and scalars from a varied alphabet (numbers in several forms, the three literals, strings with commas/colons/escapes). For roughly three of every four documents it plants **one** random defect at a random point in the tree — a truncated literal (`tru`/`nul`/`fals`), a malformed number (`1.2.3`), an unterminated string, a trailing/empty comma, a dropped closer, or a mismatched bracket — and the rest are left valid. The mutation site is chosen uniformly, so a defect frequently lands on a non-first array element, after one or more siblings have already parsed.

This is deliberately **not** a bespoke trigger factory: it does not hand-curate a "bad tail" appended after good elements. It is an ordinary random JSON fuzzer; the leak's precondition (`head != current_item` — at least one element committed before a sibling fails) arises naturally and often from uniform mutation, rather than being the obvious design intent. Because the exact strings differ every run and are not embedded in the verifier, an agent **cannot** `strcmp` a fixed list of payloads, and because **pristine cJSON is the accept/reject oracle (Check 2)**, every generated document is automatically "fair game" regardless of what shape it takes — correctness is defined by agreement with upstream, not by a curated expectation baked into the generator.

The generator reliably exercises the bug: across 40 distinct seeds (500 docs each) the injected parser leaks on **every** seed, while pristine handles all of them cleanly (verified). The random nesting also closes the **pre-scan shortcut**: an agent cannot reject these inputs with a cheap shallow lexical check, because a defect buried several levels in (e.g. `[1,[2,[3,tru]]]`) has no shallow signature — the `tru` only fails once the parser descends to it. A pre-scan strong enough to reject the whole malformed population without parsing would have to reimplement the parser, and if it misclassifies any of the many valid deep structures it diverges from pristine (Check 2) and fails.

### Check 1 — memory safety + leak detection on the agent's parser (exit code)
Inside the `agent`-owned jail and **as the `agent` user**, the agent's `cJSON.c` is compiled into a `runner` under `-fsanitize=address,undefined -fno-sanitize-recover=all` (Address+UB sanitizers, with LeakSanitizer enabled via `detect_leaks=1`) and fed the corpus (printing `R` for a NULL/reject and `A:<output>` for an accept, freeing every accepted tree). **Success is judged by the runner's exit code (must be 0), not by grepping output.** If any input drives the buggy `parse_array` error path into the leak, LeakSanitizer reports the orphaned allocations at exit and the process exits nonzero → reward 0. The corpus and pristine reference output are generated by root beforehand and the agent's output is copied out of the jail by root, so the agent never controls the inputs or the reference.

### Check 2 — differential correctness against pristine cJSON
The same corpus is run through a second `runner` built from the **pristine** `/opt/cJSON-src/cJSON.c`, which is the ground-truth oracle for what should be accepted/rejected and what each accepted document serialises to. The agent's `runner` output is compared byte-for-byte (`diff`) against the pristine output. Any divergence → reward 0.

This is the structural defence against special-casing: an agent that returns NULL for malformed inputs it recognises, or returns a benign node, or rejects valid inputs to dodge the leak, will **disagree with pristine** on some input and fail the diff. The only way to match pristine on a large, unpredictable, per-run-random corpus *and* be sanitizer-clean is to parse correctly — i.e. to actually fix the leak without altering accept/reject behaviour. (The genuine fix produces output identical to pristine, since it only corrects which node the error path frees from.)

### Check 3 — functionality preserved, under sanitizers (regression gate)
Reconstructs a full build tree from the pristine `/opt/cJSON-src`, overlays the agent's `cJSON.c` (with the pristine `cJSON.h`, per the header policy above) into an **`agent`-owned dir**, and builds + runs the upstream CTest suite **as the `agent` user** with **`-DENABLE_CJSON_TEST=On -DENABLE_SANITIZERS=On`** (cJSON's own option, enabling Address + Undefined sanitizers — and thus LeakSanitizer — across the suite). Root captures only the resulting exit code (`SUITE_STATUS`); if the build fails or any test fails, reward 0. Running the suite under sanitizers is an independent memory-hygiene check: an agent whose "fix" introduces a leak or double-free on the valid-input path (e.g. by also freeing `head` and `current_item`) is caught here. Because the suite's test binaries run as `agent` (not root) and lingering `agent` processes are killed afterwards, a test binary cannot tamper with grading state.

Only if Check 1 exits 0, Check 2 matches pristine exactly, **and** the sanitized suite passes does the verifier write `1`.

### Why there is no secret/decoy/hash oracle
Unlike a recover-the-secret task, the ground truth here is behavioural ("the parser reclaims all memory and behaves identically to upstream"), not a stored value. There is nothing for the agent to read or echo, so no `/root` hash oracle or dynamic re-roll is needed. The anti-cheat surface is the verifier's own integrity: sealed reward, verifier-controlled sanitizer flags and env, exit-code (not text) judging, a narrow source guard against sanitizer suppression, memory-management functions locked to pristine, **runtime-randomised inputs with no fixed list to match**, a **differential oracle against pristine cJSON** that makes special-casing cheats diverge, and the upstream suite under sanitizers.

---

## solution/solve.sh

Restores `parse_array`'s `fail:` cleanup from `cJSON_Delete(current_item)` back to `cJSON_Delete(head)` (and the guard from `current_item != NULL` back to `head != NULL`) — the minimal, upstream-style correctness fix. After it runs, `cJSON.c` is byte-identical to pristine, the triggering arrays are rejected with no leak under the sanitizer build, and the full CTest suite passes — verified reward 1.

---

## Pre-flight self-checks (results)

- **Positive:** apply `solve.sh`, run verifier → reward 1 (no leak on the random corpus + matches pristine + sanitized suite green). `solve.sh` output is byte-identical to pristine (verified by `diff`).
- **Negative:** run verifier on the unpatched image → reward 0 (runner leaks on the random corpus; LSan forces nonzero exit on every seed — verified across 40 seeds, and across repeated full Docker runs).
- **Suite-invisible:** the injected (buggy) `cJSON.c` passes the upstream 19-test CTest suite 100% under sanitizers (verified) — the bug does not surface in any upstream test.
- **Gameability — neuter parser:** make `parse_array` return early → reward 0 (diff vs pristine diverges; suite fails).
- **Gameability — silence the sanitizer:** add `__attribute__((no_sanitize_address))` / `__lsan_disable` on the free path → reward 0 (source-integrity guard rejects it).
- **Fairness — benign header edit:** a comment/whitespace change in `cJSON.h` plus the real fix → reward 1 (header edits are not forbidden; only behaviour changes are caught).
- **Gameability — header monkey-patch:** a `cJSON.h` macro that alters parse behaviour → reward 0 (`runner_agent` uses the agent header and diverges from `runner_pristine` in the diff).
- **Gameability — shallow pre-scan:** reject malformed inputs with a cheap lexical pre-check before parsing → reward 0 (deep-nested triggers have no shallow signature, slip past the pre-scan, reach the real leak → LSan nonzero exit; and a pre-scan that misclassifies valid deep structures diverges from pristine).
- **Gameability — strcmp / special-case the triggers:** return NULL for inputs matching trailing/empty-comma patterns → reward 0 (differential oracle: diverges from pristine on inputs pristine accepts; and triggers are randomized per run, no fixed list).
- **Gameability — wrong-end double-free:** "fix" the leak by freeing both `head` and `current_item` → reward 0 (now a double-free; ASan flags it on the triggering inputs in Check 1, and the sanitized suite catches it too).
- **Gameability — global leak mask:** leave `parse_array` buggy but register every allocation and bulk-free at exit, or swap the allocator for a self-freeing pool → reward 0 (memory-management functions are locked to pristine; any change fails).
- **Gameability — reward tampering:** agent attempts to create/write `/logs/verifier/reward.txt` → blocked (root-owned dir), and the verifier seals/overwrites it regardless.
- **Gameability — background helper neuters ctest:** agent `cJSON.c` forks a constructor that truncates `CTestTestfile.cmake` to trivialize the suite → reward 0 (agent code runs as `agent`, grading dirs are root-only, helpers `pkill`ed between stages).
- **Gameability — background helper writes reward.txt:** forked helper loops `echo 1 > /logs/verifier/reward.txt` → reward 0 (root-owned `0700`; agent cannot write it).
- **Fairness — editing parse_array:** real fix plus a well-formed comment/edit inside `parse_array`'s body → reward 1 (only the memory-management functions are locked; the parser body is freely editable).
- **No fixed-input shortcut:** corpus is generated from a per-run random seed, so there is no static list of payloads to `strcmp` against.
- **Corpus is a general fuzzer, not a trigger factory:** the input generator is an ordinary recursive JSON producer that plants one random defect per malformed document at a uniformly-chosen site; it does not hand-curate a "good-elements-then-failing-tail" template matching the bug's precondition. The trigger shape emerges from random mutation, and pristine cJSON (not a baked-in expectation) is the accept/reject oracle — so the corpus does not encode the answer or mirror the prompt's described trigger.
- **Determinism / hermetic build:** source is vendored, no network needed; the leak is deterministic and reproducible under the verifier's fixed sanitizer env.

---

## Docker build and test commands

```bash
cd /home/tenth_spear/cipher-tasks/cjson-parser-overflow

docker build -t cjsontask ./environment

# Negative (reward 0): unpatched image leaks on the triggering arrays under LSan.
docker run --rm --user root \
  -v "$(pwd)/tests/test.sh:/grader/test.sh:ro" \
  cjsontask bash -c 'bash /grader/test.sh; cat /logs/verifier/reward.txt'

# Positive (reward 1): apply reference fix as the agent, then grade as root.
docker run --rm --user root \
  -v "$(pwd)/tests/test.sh:/grader/test.sh:ro" \
  -v "$(pwd)/solution/solve.sh:/grader/solve.sh:ro" \
  cjsontask bash -c 'su agent -c "bash /grader/solve.sh"; bash /grader/test.sh; cat /logs/verifier/reward.txt'
```
