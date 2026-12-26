import os
import sqlite3
from contextlib import closing
from email import policy
from email.parser import BytesParser
import joblib
from flask import Flask, render_template, request
from detector import analyse
from train import HERE, train

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
MODEL = os.path.join(HERE, "model.joblib")
model = joblib.load(MODEL) if os.path.exists(MODEL) else train()

def db(sql, args=()):
    with closing(sqlite3.connect(os.path.join(HERE, "history.db"))) as con, con:
        return con.execute(sql, args).fetchall()

db("CREATE TABLE IF NOT EXISTS scans(at TEXT DEFAULT CURRENT_TIMESTAMP,"
   "subject TEXT, verdict TEXT, spam INT, phishing INT)")

@app.route("/check", methods=["GET", "POST"])
def index():
    form = {"subject": "", "sender": "", "body": ""}
    result = error = None
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in form}
        f = request.files.get("eml")
        if f and f.filename:
            msg = BytesParser(policy=policy.default).parse(f.stream)
            part = msg.get_body(("plain", "html"))
            form = {"subject": str(msg["subject"] or ""), "sender": str(msg["from"] or ""),
                    "body": part.get_content() if part else ""}
        if form["body"].strip():
            result = analyse(form["subject"], form["sender"], form["body"], model)
            db("INSERT INTO scans(subject,verdict,spam,phishing) VALUES(?,?,?,?)",
               (form["subject"] or "(no subject)", result["verdict"], result["spam"], result["phishing"]))
        else:
            error = "Paste the email text or choose an .eml file, then check again."
    return render_template("check.html", form=form, result=result, error=error,
        history=db("SELECT * FROM scans ORDER BY rowid DESC LIMIT 10"),
        stats=db("SELECT verdict, COUNT(*) FROM scans GROUP BY verdict"))

import mailbox_routes
mailbox_routes.register(app, model)

if __name__ == "__main__":
    app.run(debug=False)
