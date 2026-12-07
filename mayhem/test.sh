#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer checks of zsign's real behavior, through the NORMAL-flags build
# (mayhem/out/test/bin/zsign, built by build.sh). Upstream ships no automated suite (test/linux/test.sh
# needs private IPAs, a p12 and a provisioning profile that are not in the repo), so this drives the
# CLI on committed fixtures and asserts exact parsed fields / signing results.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

ZSIGN="$SRC/mayhem/out/test/bin/zsign"
DYLIB="$SRC/test/dylib/bin/demo1.dylib"
IPA="$SRC/mayhem/zsign_ipa/testsuite/demo.ipa"
CER="$SRC/mayhem/zsign_check/testsuite/selfsigned.cer"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/zsign-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

passed=0 failed=0
check() { # check <name> <output> <expected-fixed-string>...
  local name="$1" out="$2"; shift 2
  local e
  for e in "$@"; do
    if ! grep -qF -- "$e" <<<"$out"; then
      echo "FAIL: $name: missing: $e"; failed=$((failed+1)); return
    fi
  done
  echo "PASS: $name"; passed=$((passed+1))
}

if [ ! -x "$ZSIGN" ]; then
  echo "FAIL: $ZSIGN missing (build.sh should have built it)"
  emit_ctrf zsign-kat 0 1; exit 1
fi

# 1) Mach-O info: parsed header, load commands and the embedded CodeDirectory digests.
cp "$DYLIB" "$WORK/info.dylib"
out="$("$ZSIGN" "$WORK/info.dylib" 2>&1)"
check macho-info "$out" \
  $'FileType: \tMH_DYLIB' $'CPUArch: \tarm64' $'CommandCount: \t18' $'CodeLength: \t50096 (48.92 KB)' \
  $'SignLength: \t1194 (1.17 KB)' $'identifier: \tdemo.dylib.47ba6b93.unsigned' \
  '/System/Library/Frameworks/UIKit.framework/UIKit' \
  $'SHA-256:\te208f8bf0a4b515fe9e8913aead0954d98f0945c9dc8932040881014f7d4d531'

# 2) Ad-hoc re-sign in place: the new signature has a different, known size.
cp "$DYLIB" "$WORK/sign.dylib"
"$ZSIGN" -q -a -f "$WORK/sign.dylib" >/dev/null 2>&1
out="$("$ZSIGN" "$WORK/sign.dylib" 2>&1)"
check macho-adhoc-sign "$out" $'SignLength: \t912 (912 B)' $'SpareLength: \t288 (288 B)' $'identifier: \tsign.dylib' \
  $'SHA-256:\t170f76c114b2197d106bbf00f3ce2f2caa5c7522a95d1fecdaf89126b6dc9a28' \
  $'SHA-256:\teda0e349a903d27ba3b4d17ddb7364e137bc8292a2457384a8dfa9a663f78802'

# 3) Dylib removal: -D drops the libobjc load command and keeps the others.
cp "$DYLIB" "$WORK/rm.dylib"
"$ZSIGN" -q -a -D libobjc.A.dylib "$WORK/rm.dylib" >/dev/null 2>&1
"$ZSIGN" -q -a -D /usr/lib/libobjc.A.dylib "$WORK/rm.dylib" >/dev/null 2>&1
out="$("$ZSIGN" "$WORK/rm.dylib" 2>&1)"
if grep -qF 'libobjc.A.dylib' <<<"$out" || ! grep -qF '/usr/lib/libSystem.B.dylib' <<<"$out"; then
  echo "FAIL: macho-remove-dylib"; failed=$((failed+1))
else
  echo "PASS: macho-remove-dylib"; passed=$((passed+1))
fi

# 4) IPA: unzip, sign the bundle ad hoc, re-zip; the output must contain the sealed resources.
out="$(cd "$WORK" && "$ZSIGN" -a -o "$WORK/out.ipa" -t "$WORK" "$IPA" 2>&1)"
check ipa-sign "$out" $'AppName: \tDemo' $'BundleId: \tcom.example.demo' $'SignFile: \tDemo' 'Archive OK!'
lst="$(python3 -I -c 'import sys,zipfile; print("\n".join(zipfile.ZipFile(sys.argv[1]).namelist()))' "$WORK/out.ipa" 2>&1)"
check ipa-contents "$lst" 'Payload/Demo.app/_CodeSignature/CodeResources' 'Payload/Demo.app/Demo' 'Payload/Demo.app/Info.plist'

# 5) Certificate check of a DER certificate.
out="$("$ZSIGN" -C "$CER" 2>&1)"
check cert-check "$out" $'Name:\tzsign test' $'Org:\tExample' $'Team:\tABCDE12345' \
  $'Serial:\t65:AD:2F:98:52:D1:C1:63:C1:34:52:6F:72:6C:44:60:89:65:B7:2F' $'Algorithm:\tRSA 1024-bit'

# 6) Ad-hoc sign an executable with an entitlements plist: the XML is parsed and re-encoded as the
#    entitlements slot and the DER entitlements slot (known digest).
EXEC="$SRC/mayhem/demo-exec.macho"
cp "$EXEC" "$WORK/ent"
"$ZSIGN" -q -a -e "$SRC/mayhem/zsign_entitlements/testsuite/entitlements.plist" "$WORK/ent" >/dev/null 2>&1
out="$("$ZSIGN" "$WORK/ent" 2>&1)"
check entitlements-sign "$out" 'CSSLOT_DER_ENTITLEMENTS' '<string>ABCDE12345.com.example.demo</string>' \
  $'SHA-256:\t899d07cb08c292e86919f82137b97aeb3a8cfd2640fc2ba3ced787c6d1b3e4f1'

# 7) Sign with a provisioning profile + p12: team id, entitlements and certificate chain come from
#    the CMS-wrapped profile and the p12.
cp "$EXEC" "$WORK/prov"
"$ZSIGN" -q -k "$SRC/mayhem/zsign_provision/test.p12" -m "$SRC/mayhem/zsign_provision/testsuite/demo.mobileprovision" "$WORK/prov" >/dev/null 2>&1
out="$("$ZSIGN" "$WORK/prov" 2>&1)"
check provision-sign "$out" $'teamid: \tABCDE12345' 'CSSLOT_SIGNATURESLOT' \
  $'iPhone Developer: zsign test (ABCDE12345)\t<=\tzsign test CA' \
  $'SHA-256:\t899d07cb08c292e86919f82137b97aeb3a8cfd2640fc2ba3ced787c6d1b3e4f1'

emit_ctrf zsign-kat "$passed" "$failed"
