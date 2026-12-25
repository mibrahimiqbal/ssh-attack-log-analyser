"""The web dashboard. It only reads the database, and only this computer can open it."""
from flask import Flask, abort, g, render_template

from . import analysis, database, mitre
from .safe_text import defang


def column_chart(points, height=160, width=24):
    """Work out the size and position of each column in the daily chart."""
    # Spread a few days across the page. With many days, the chart scrolls.
    step = max(48, 1040 // max(len(points), 1))
    highest = max((count for _, count in points), default=0) or 1
    bars = []
    for index, (label, count) in enumerate(points):
        size = round(count / highest * height, 1)
        bars.append({"label": label, "count": count, "x": index * step + (step - width) / 2,
                     "y": height - size, "height": size, "middle": index * step + step / 2})
    return {"bars": bars, "height": height, "width": max(len(points) * step, 1),
            "step": step, "bar_width": width, "highest": highest}


def bar_list(items):
    """Add each item's share of the largest, so bars can be drawn to scale."""
    highest = max((count for _, count in items), default=0) or 1
    return [{"value": value, "count": count, "percent": round(count / highest * 100, 1)}
            for value, count in items]


def create_app(db_path, note=None):
    app = Flask(__name__)
    # Refuse requests that arrive under any other site's name.
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
    app.jinja_env.filters["defang"] = defang
    app.jinja_env.filters["attack_link"] = mitre.link
    app.jinja_env.globals["note"] = note

    def db():
        if "db" not in g:  # `g` lasts for one request.
            g.db = database.connect(db_path)
        return g.db

    @app.teardown_appcontext
    def close_db(_error):
        if "db" in g:
            g.pop("db").close()

    @app.after_request
    def add_security_headers(response):
        # Even if attacker text became HTML, the browser would refuse to run it.
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; img-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def dashboard():
        return render_template(
            "dashboard.html",
            totals=analysis.totals(db()),
            chart=column_chart(analysis.attempts_per_day(db())),
            lists=[("Most-tried usernames", "Username", bar_list(analysis.top_usernames(db()))),
                   ("Most-tried passwords", "Password", bar_list(analysis.top_passwords(db()))),
                   ("Busiest IP addresses", "IP address", bar_list(analysis.top_ips(db())))],
            after=analysis.after_login(db()),
            ports=bar_list(analysis.relay_ports(db())),
            guessers=analysis.password_guessers(db()),
            shared_keys=analysis.shared_ssh_keys(db()),
            sprayers=analysis.password_sprayers(db()),
            techniques=analysis.techniques_seen(db()),
            break_ins=analysis.break_ins(db()),
            rules=analysis,
        )

    @app.get("/session/<session_id>")
    def session(session_id):
        details = analysis.session_details(db(), session_id)
        if details is None:
            abort(404)
        return render_template("session.html", **details)

    return app
