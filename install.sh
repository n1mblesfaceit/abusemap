#!/bin/sh
# abusemap installer for macOS and Linux. Run again to update.
set -e
URL="https://raw.githubusercontent.com/n1mblesfaceit/abusemap/main/abusemap.py"
APP="$HOME/.abusemap"
BIN="$HOME/.local/bin"

# On a clean Mac "python3" is only a stub that opens an install window.
if [ "$(uname)" = "Darwin" ] && [ "$(command -v python3)" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then
  echo "Python is missing. Install it from https://www.python.org/downloads/ and run this again."
  exit 1
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
  echo "Python 3.9 or newer is needed: https://www.python.org/downloads/"
  exit 1
fi

mkdir -p "$APP" "$BIN"
curl -fsSL "$URL" -o "$APP/abusemap.py.new"
python3 -m py_compile "$APP/abusemap.py.new"
mv "$APP/abusemap.py.new" "$APP/abusemap.py"
printf '#!/bin/sh\nexec python3 "$HOME/.abusemap/abusemap.py" "$@"\n' > "$BIN/abusemap"
chmod +x "$BIN/abusemap"

case ":$PATH:" in
  *":$BIN:"*) echo "Done. Type: abusemap" ;;
  *)
    case "${SHELL:-}" in
      */zsh) RC="$HOME/.zshrc" ;;
      */bash) if [ "$(uname)" = "Darwin" ]; then RC="$HOME/.bash_profile"; else RC="$HOME/.bashrc"; fi ;;
      *) RC="$HOME/.profile" ;;
    esac
    LINE='export PATH="$HOME/.local/bin:$PATH"'
    grep -qsF "$LINE" "$RC" || printf '\n%s\n' "$LINE" >> "$RC"
    echo "Done. Open a NEW Terminal window and type: abusemap"
    ;;
esac
