#!/bin/sh
# Compile src/app.jsx -> app.js (needs Node). React/Chart.js are vendored in vendor/, so no CDN is used at runtime.
set -e
cd "$(dirname "$0")"
[ -d node_modules ] || npm install --no-save @babel/core @babel/cli @babel/preset-react
npx babel src/app.jsx --config-file ./babel.config.json -o app.js
echo "built web/app.js"
