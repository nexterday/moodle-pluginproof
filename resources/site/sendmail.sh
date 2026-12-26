# Takes the place of a mail server: each mail becomes a file, and nothing is sent.
file=$(mktemp /tmp/pluginproof/mail/XXXXXXXX) && cat > "$file"
