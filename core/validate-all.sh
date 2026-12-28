#!/bin/sh
# Complete validation.
#   ./validate-all.sh JAVA17_HOME JAVA21_HOME              offline, needs only the two JDKs
#   ./validate-all.sh JAVA17_HOME JAVA21_HOME --reference  also rebuilds the fixtures from the pinned
#                                                          official libraries and compares them
set -eu
cd "$(dirname "$0")"
[ $# -ge 2 ] || { echo "Usage: $0 JAVA17_HOME JAVA21_HOME [--reference]"; exit 2; }
unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS
J17=$1/bin; J21=$2/bin
"$J17/java" -version 2>&1 | grep -q '"17\.' || { echo "Not Java 17: $1"; exit 2; }
"$J21/java" -version 2>&1 | grep -q '"21\.' || { echo "Not Java 21: $2"; exit 2; }
mkdir -p results
run() { if "$1/java" tools/Validate.java all > "$2" 2>&1; then echo "ok    $3"; else cat "$2"; echo "FAIL  $3"; exit 1; fi; }

if [ "${3:-}" = "--reference" ]; then
  ./reference/regenerate.sh
  (cd fixtures && sha256sum -c SHA256SUMS)
  echo "ok    fixtures rebuilt from pinned libraries are byte-for-byte identical"
fi
run "$J17" results/java17.txt "build, tests and mutations on Java 17"
rm -rf build17 && cp -r build/base build17
run "$J21" results/java21.txt "build, tests and mutations on Java 21"
cross() { "$1/java" -cp "$2/main:$2/test" poc.webhooksig.Tests fixtures | tail -1 | grep -q ' passed, 0 failed$' || { echo "FAIL  $3"; exit 1; }; echo "ok    $3"; }
cross "$J17" build/base "compiled on Java 21, run on Java 17"
cross "$J21" build17 "compiled on Java 17, run on Java 21"
rm -rf build build17
echo "ALL PASSED"
