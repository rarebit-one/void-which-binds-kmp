#!/usr/bin/env bash
# Publishes :custody-android to a throwaway local Maven repo and checks what a consuming app would
# resolve (#156): the coordinates `one.rarebit.voidwhichbinds:void-which-binds-custody-android` at
# the build.gradle.kts version, a POM that names `void-which-binds-client` at that SAME version (one
# version stream: a custody artifact must never pull a different client), the AAR and its sources,
# and the named profiles inside the AAR. Run by CI on every PR and by publish.yml before a release.
set -euo pipefail

cd "$(dirname "$0")/.."
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' build.gradle.kts)"
test -n "$version" || { echo "::error::no top-level version = \"…\" in build.gradle.kts"; exit 1; }

repo="$(mktemp -d)"
trap 'rm -rf "$repo"' EXIT
./gradlew :custody-android:publishReleasePublicationToMavenLocal -Dmaven.repo.local="$repo" \
  --no-daemon --stacktrace -q

dir="$repo/one/rarebit/voidwhichbinds/void-which-binds-custody-android/$version"
pom="$dir/void-which-binds-custody-android-$version.pom"
aar="$dir/void-which-binds-custody-android-$version.aar"
for f in "$pom" "$aar" "$dir/void-which-binds-custody-android-$version-sources.jar"; do
  test -s "$f" || { echo "::error::missing publication file: ${f#"$repo"/}"; exit 1; }
done

python3 - "$pom" "$version" <<'PY'
import sys
import xml.etree.ElementTree as ET

pom, version = sys.argv[1], sys.argv[2]
ns = {"m": "http://maven.apache.org/POM/4.0.0"}
root = ET.parse(pom).getroot()
def text(path, node=root):
    return node.findtext(path, namespaces=ns)
assert text("m:groupId") == "one.rarebit.voidwhichbinds", text("m:groupId")
assert text("m:artifactId") == "void-which-binds-custody-android", text("m:artifactId")
assert text("m:version") == version, text("m:version")
clients = [d for d in root.findall("m:dependencies/m:dependency", ns)
           if text("m:groupId", d) == "one.rarebit.voidwhichbinds"]
coords = [(text("m:artifactId", d), text("m:version", d), text("m:scope", d)) for d in clients]
assert coords == [("void-which-binds-client", version, "compile")], coords
print(f"POM ok: void-which-binds-custody-android:{version} -> void-which-binds-client:{version}")
PY

classes="$(mktemp -d)"
trap 'rm -rf "$repo" "$classes"' EXIT
unzip -q -o "$aar" classes.jar -d "$classes"
for cls in CustodyProfile DeviceKeyring SealedSecretStore DeviceStateFiles PairDeepLink; do
  unzip -l "$classes/classes.jar" "one/rarebit/voidwhichbinds/custody/android/$cls.class" >/dev/null \
    || { echo "::error::$cls is not in the published AAR"; exit 1; }
done
echo "AAR ok: the custody classes are published"
