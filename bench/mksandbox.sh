#!/bin/sh
# Throwaway Claude Code / Codex config with a dummy key, so tests never touch the real ones.
S=${1:-$HOME/.cache/mirage-tools/sandbox}; mkdir -p "$S/claude" "$S/codex" "$S/proj"
cat > "$S/claude/.claude.json" <<J
{"hasCompletedOnboarding":true,"theme":"dark","lastOnboardingVersion":"9.9.9","numStartups":5,"customApiKeyResponses":{"approved":["dummy-key-0123456789"],"rejected":[]},"projects":{"$S/proj":{"hasTrustDialogAccepted":true,"hasCompletedProjectOnboarding":true}}}
J
printf '[projects."%s"]\ntrust_level = "trusted"\n' "$S/proj" > "$S/codex/config.toml"
printf '{"OPENAI_API_KEY":"sk-dummy-key"}' > "$S/codex/auth.json"
cat > "$S/run-claude" <<J
#!/bin/sh
cd "$S/proj"; export CLAUDE_CONFIG_DIR="$S/claude" ANTHROPIC_API_KEY=sk-ant-dummy-key-0123456789 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
exec "$(command -v claude)" "\$@"
J
cat > "$S/run-codex" <<J
#!/bin/sh
cd "$S/proj"; export CODEX_HOME="$S/codex"; exec "$(command -v codex)" "\$@"
J
chmod +x "$S/run-claude" "$S/run-codex"
