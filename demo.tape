# wardbox — VHS Terminal Demo Script
# Generate the GIF with: vhs demo.tape
# Requires: https://github.com/charmbracelet/vhs and `wardbox` in PATH

Output docs/demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 15
Set Width 1180
Set Height 720
Set Padding 20
Set TypingSpeed 40ms
Set Theme "Catppuccin Mocha"

Hide
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Show

Sleep 500ms
Type "# 1. Zero-credential live security & scheduling sandbox"
Enter
Sleep 400ms
Type "wardbox demo"
Enter
Sleep 4s

Type "# 2. Sub-10ms local CJK + English SQLite FTS5 search ($0/1k)"
Enter
Sleep 400ms
Type "wardbox search --sample \"invoice\""
Enter
Sleep 2500ms

Type "# 3. Inspect out-of-band HITL approval outbox (SHA-256 digest + risk flags)"
Enter
Sleep 400ms
Type "wardbox outbox list --sample"
Enter
Sleep 3500ms
