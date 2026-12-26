#!/usr/bin/env bash
# build-phar.sh <file>: packs the program and its libraries, without those for development, into one file.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git -C "$root" archive HEAD bin src data resources composer.json composer.lock LICENSE | tar -x -C "$work"
composer=(${COMPOSER_BIN:-composer})
"${composer[@]}" install --working-dir="$work" --no-dev --no-interaction --no-progress --no-scripts --no-plugins \
    --classmap-authoritative --quiet
rm -f "$out"
php -d phar.readonly=0 -- "$work" "$out" <<'PHP'
<?php
[, $work, $out] = $argv;
$phar = new Phar($out, 0, 'pluginproof.phar');
$phar->startBuffering();
$phar->buildFromDirectory($work, '~/(bin|src|data|resources|vendor)/|/LICENSE$~');
$phar->setStub("#!/usr/bin/env php\n<?php\nPhar::mapPhar('pluginproof.phar');\n"
    . "require 'phar://pluginproof.phar/bin/pluginproof';\n__HALT_COMPILER();\n");
$phar->stopBuffering();
$phar->compressFiles(Phar::GZ);
PHP
chmod +x "$out"
php "$out" version
