# Vigil terminal demo. Render from the repo root:  vhs docs/demo/demo.tape
# Every line on screen is real output of the vigil binary; setup is hidden.
# Uses a throwaway config/state dir (example.com, localhost only).

Output docs/demo.gif

Require bash

Set Shell bash
Set FontSize 20
Set FontFamily "Menlo"
Set Width 1280
Set Height 780
Set Padding 28
Set Framerate 20
Set TypingSpeed 45ms
Set CursorBlink false
Set Theme { "name": "vigil", "background": "#101216", "foreground": "#e7e9ed", "cursor": "#ffb020", "selection": "#30363d", "black": "#16191e", "red": "#ff5555", "green": "#5fd38d", "yellow": "#ffb020", "blue": "#6cb6ff", "magenta": "#d68cff", "cyan": "#56d4dd", "white": "#e7e9ed", "brightBlack": "#5c626b", "brightRed": "#ff6e6e", "brightGreen": "#7ee2a8", "brightYellow": "#ffc857", "brightBlue": "#8cc8ff", "brightMagenta": "#e0a8ff", "brightCyan": "#7ee6ec", "brightWhite": "#ffffff" }

Hide
Type "source docs/demo/setup.sh"
Enter
Sleep 2s
Show

# 1. Where the early warnings come from
Type "vigil sources"
Sleep 400ms
Enter
Sleep 3s

Hide
Type "clear"
Enter
Sleep 300ms
Show

# 2. Mint a canary token to plant where only an intruder would look
Type "vigil sensor canary mint db-backup-key"
Sleep 400ms
Enter
Sleep 5s

Hide
Type "CANARY=$(vigil sensor canary list | tail -1 | awk '{print $NF}'); clear"
Enter
Sleep 500ms
Show

# 3. Run the decoy sensor on localhost, then play the attacker
Type "vigil sensor run --port 8099 &"
Sleep 400ms
Enter
Sleep 1.5s
Hide
Enter
Sleep 300ms
Show
Type "# the attacker found the planted key and tries it with sqlmap:"
Enter
Sleep 600ms
Type `curl -s -A "sqlmap/1.7" http://127.0.0.1:8099$CANARY > /dev/null`
Sleep 500ms
Enter
Sleep 6s

# 4. The offender is staged for you to approve; Vigil never blocks on its own
Type "vigil sensor blocklist"
Sleep 400ms
Enter
Sleep 4.5s

Hide
Type "kill %1; wait 2>/dev/null; clear"
Enter
Sleep 500ms
