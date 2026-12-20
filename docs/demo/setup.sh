# Hidden setup for demo.tape: throwaway config + state, nothing touches the repo or ~/vigil-live.
DEMO_DIR="${DEMO_DIR:-$(mktemp -d -t vigil-demo)}"
REPO="$(pwd)"
mkdir -p "$DEMO_DIR"
cat > "$DEMO_DIR/vigil.yaml" <<'YAML'
organization: example-co
domains:
  - example.com
notify:
  report_dir: ""
YAML
export PATH="$REPO/.venv/bin:$PATH"
export VIGIL_CONFIG="$DEMO_DIR/vigil.yaml" VIGIL_STATE_DIR="$DEMO_DIR/.vigil"
export PYTHONUNBUFFERED=1
unset TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID HIBP_API_KEY ANTHROPIC_API_KEY
cd "$DEMO_DIR"
export PS1='\[\033[38;2;255;176;32m\]❯\[\033[0m\] '
clear
