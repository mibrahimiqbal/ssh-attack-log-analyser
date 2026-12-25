"""Make attacker-supplied text safe to show to a person."""


def defang(text):
    """Break links so nobody opens a dangerous one by accident."""
    return (text.replace("http://", "hxxp://").replace("https://", "hxxps://")
                .replace("ftp://", "fxp://"))


def markdown_code(text, limit=120):
    """Show text as code in a Markdown table without letting it break out."""
    text = "".join(char if char.isprintable() else "?" for char in defang(text))
    if len(text) > limit:
        text = text[:limit] + "..."
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`" if text else "(empty)"
