# Reproduction 08A / Reproducing 08A

## Conditions

FR — Utiliser un Mac de laboratoire isolé, sans réseau, sans clés opérationnelles, avec Rosetta, un seul rédacteur et plus de 40 Gio libres au départ. Maintenir 30 Gio libres. Utiliser des chemins physiques absolus et une racine privée neuve sous OS-build. Conserver les journaux et sorties en privé. Après contrôle des preuves, lecteurs, liens et dépendances, retirer uniquement ces temporaires. Reproduire au même chemin absolu pour comparer des octets entre campagnes.

EN — Use an isolated offline lab Mac with Rosetta, no operational keys, one writer and over 40 GiB initially free. Keep 30 GiB free. Use real absolute paths and a fresh private root under OS-build. Keep logs and outputs private. After checking evidence, readers, links and dependencies, remove only these intermediates. Reuse the same absolute prefix for byte comparisons across campaigns.

[Outils et dépendances / tools and dependencies](evidence/environment.json) · [verrous / pins](source.lock.json). Rust/Cargo 1.99.1 stable, Apple clang 21, Git 2.56.1, Python 3.15.2 ARM64, cryptography 51.0.1, SQLite 3.54.1. Darwin aarch64/x86_64, UEFI aarch64/x86_64, aarch64-unknown-none-softfloat, x86_64-unknown-none. Précharger les dépendances localement. Les archives de 124 des 125 paquets du relevé ont été vérifiées. Le paquet WASI absent est inutilisé ici. / Supply dependencies locally. 124 of 125 package archives checked. Missing WASI is unused in this matrix.

## Inventaires / Inventories

[Projection](inventory.json) · [répartition / partition](boundary.json) · [histoire / history](history.json). UTF-8, tri par chemin complet relatif au dépôt / sorted by full repository-relative path. One LF-terminated row per entry, one ASCII space per separator, lowercase digest.

```text
100644 <SHA-256> <path>
```

| Liste / list | SHA-256 |
|---|---|
| 113 | c4af1139bd4f083636b588707ed1e62d139e862f6e0d5a5796adb23e4dc4d5b7 |
| 114 avec notice / with notice | 1fc689dc2d514dffa2ec8f224f2d5400af7d3eb0b8b47b71b913b2ee1fe00afa |

## Commandes / Commands

Depuis la livraison vérifiée. OS désigne un checkout historique complet, propre et dédié à la base indiquée. REPOS contient les dépôts Foundation locaux avec tous les objets verrouillés. B doit être absent. PY sélectionne Python. RUST_BIN et GIT_BIN désignent les dossiers des outils. Vérifier la priorité des outils avec le relevé d’environnement. / Start at the verified delivery root. OS is a dedicated clean full checkout at the pinned base. REPOS holds Foundation repositories with all pinned objects locally available. B must be absent. PY selects Python. RUST_BIN and GIT_BIN are tool directories. Check tool precedence against the environment record.

```bash
set -euo pipefail
umask 077
: "${OS:?}" "${REPOS:?}" "${B:?}" "${PY:?}" "${GIT_BIN:?}" "${RUST_BIN:?}"
export PATH="$(dirname "$PY"):$GIT_BIN:/usr/bin:/bin:/usr/sbin:/sbin:$RUST_BIN:/opt/homebrew/bin"
export GIT_OPTIONAL_LOCKS=0 GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 GIT_TERMINAL_PROMPT=0
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 RUSTUP_AUTO_INSTALL=0 RUSTUP_TOOLCHAIN=stable PYTHONDONTWRITEBYTECODE=1
unset MAKEFLAGS GNUMAKEFLAGS MAKEFILES GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
base=af302a9b0b63df88b9b808914c21ad4ffd4691de
test "$(git -C "$OS" rev-parse HEAD)" = "$base"
test -z "$(git -C "$OS" status --porcelain)"
"$PY" -IB migration/verify.py "$OS"
mkdir -m 700 "$B"
mkdir "$B/ref" "$B/proj"
X="$B/assembly"
providers=(--utils "$REPOS/NovaCoreUtils" --fs "$REPOS/NovaFS" --sdk "$REPOS/NovaSDK"
  --kernel "$REPOS/NovaKernel" --drivers "$REPOS/NovaDrivers" --shell "$REPOS/NovaShell" --net "$REPOS/NovaNet")
"$PY" -IB migration/project.py "$OS" "$B/replayed" "$B/mapping.json"
cmp migration/history.json "$B/mapping.json"
"$PY" -IB tools/test_compare.py -v
"$PY" -IB tools/test_assembly.py --work "$B" --os "$OS" "${providers[@]}" > "$B/gates.json"
"$PY" -IB tools/without_copies.py "$OS" "$B/incomplete" "$B/witness" "${providers[@]}" > "$B/omission.json"

run_matrix() {
  local side="$1" logs="$2" arch group
  "$PY" -IB tools/environment.py "$X" > "$logs/environment.json"
  "$PY" -IB tools/probe.py "$side" "$X" "$OS" registry aarch64 > "$logs/registry.log" 2>&1
  for arch in aarch64 x86_64
  do
    for group in host python firmware native kernel lab
    do
      "$PY" -IB tools/probe.py "$side" "$X" "$OS" "$group" "$arch" > "$logs/$group-$arch.log" 2>&1
    done
  done
}
"$PY" -B "$OS/components/novacoreutils.py" assemble "$REPOS/NovaCoreUtils" "$X" --revision "$base" \
  --novafs-repo "$REPOS/NovaFS" --novasdk-repo "$REPOS/NovaSDK" \
  --novakernel-repo "$REPOS/NovaKernel" --novadrivers-repo "$REPOS/NovaDrivers" \
  --novashell-repo "$REPOS/NovaShell" --novanet-repo "$REPOS/NovaNet"
run_matrix reference "$B/ref"
test ! -e "$B/baseline"
test ! -L "$B/baseline"
# Aucun lecteur restant / check that readers have finished before moving.
mv "$X" "$B/baseline"
"$PY" -IB tools/assemble.py assemble "$X" --os "$OS" "${providers[@]}"
"$PY" -IB tools/assemble.py check "$X" --os "$OS"
run_matrix projection "$B/proj"
cmp "$B/ref/environment.json" "$B/proj/environment.json"
"$PY" -IB tools/compare.py "$B/baseline" "$X" "$B/ref" "$B/proj" > "$B/comparison.log"
```

FR — Examiner les deux registres et les verdicts de refus. Le premier diagnostic peut dépendre de l’ordre des fichiers. Le comparateur relit les produits et compare les groupes, commandes, options, identifiants et résultats. Le condensat de chaque relevé est SHA-256 de `json.dumps(record, sort_keys=True).encode()` avec les séparateurs Python par défaut. Les chemins de sortie sous `novaOS/build` et `novaOS/target` et les deux reçus JSON sont hors du condensat des entrées. Les reçus sont contrôlés séparément. Le contrôle Auth de cet outil externe précède les sondes. Le constructeur de production ne connaît pas encore cette huitième origine.

EN — Inspect both registries and rejection outcomes. File order can affect the first diagnostic. The comparator rereads products and compares groups, commands, flags, IDs and outcomes. Each record digest is SHA-256 of `json.dumps(record, sort_keys=True).encode()` with default Python separators. The input digest excludes output directories under `novaOS/build` and `novaOS/target` and the two JSON receipts. Receipts are checked separately. This external tool checks Auth before probes. The production builder remains unaware of the eighth source.

Diagnostics facultatifs, en espace privé séparé avant les compilations qualifiées, une commande à la fois sur chaque arbre au même chemin. Attendre l’échec et vérifier le signal et les paquets dans [le relevé](evidence/off-profile.json). / Optional diagnostics in separate private runs before qualified builds, one command at a time on each tree at the same path. Expect failure and inspect signal and packages against the record.

```bash
"$PY" -IB tools/probe.py "$side" "$X" "$OS" firmware x86_64 --unprofiled
"$PY" -IB tools/probe.py "$side" "$X" "$OS" native x86_64 --unprofiled
"$PY" -IB tools/probe.py "$side" "$X" "$OS" native x86_64 --catalogue-only
```
