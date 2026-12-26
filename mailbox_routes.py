"""Inbox scanning over IMAP. The password is used per request and never saved."""
import imaplib
import re
from email import message_from_bytes, policy
from flask import jsonify, render_template, request
from detector import analyse

def connect(d):
    box = imaplib.IMAP4_SSL(d["server"].strip(), timeout=30)
    box.login(d["email"].strip(), d["password"].replace(" ", ""))
    return box

def read(raw, model):
    msg = message_from_bytes(raw, policy=policy.default)
    subject, sender = str(msg["subject"] or "(no subject)"), str(msg["from"] or "")
    try:
        part = msg.get_body(("plain", "html"))
        body = part.get_content() if part else ""
    except (LookupError, ValueError):
        body = ""
    r = analyse(subject, sender, body[:20000], model)
    return {"subject": subject, "sender": sender, "verdict": r["verdict"],
            "spam": r["verdict"] in ("Spam", "Phishing"), "reasons": r["reasons"]}

def register(app, model):
    @app.get("/")
    def inbox():
        return render_template("inbox.html")

    @app.post("/api/scan")
    def scan():
        try:
            box = connect(request.get_json())
            try:
                box.select("INBOX", readonly=True)
                validity = box.response("UIDVALIDITY")[1][0].decode()
                uids = box.uid("search", None, "ALL")[1][0].split()[-50:]
                mails = []
                for uid in reversed(uids):
                    data = box.uid("fetch", uid, "(BODY.PEEK[])")[1]  # stays unread
                    if data and isinstance(data[0], tuple):
                        mails.append({"uid": uid.decode(), **read(data[0][1], model)})
                return jsonify(mails=mails, validity=validity)
            finally:
                box.logout()
        except (imaplib.IMAP4.error, OSError):
            return jsonify(error="Could not connect. Check the address, the app password and the IMAP server."), 400

    @app.post("/api/delete")
    def delete():
        d = request.get_json()
        uids = [u for u in d["uids"] if re.fullmatch(r"\d+", u)]
        try:
            box = connect(d)
            try:
                folders = box.list()[1]
                trash = next((re.search(r'"([^"]+)"$|(\S+)$', f.decode()).group(0)
                              for f in folders if rb"\Trash" in f), None)
                box.select("INBOX")
                if box.response("UIDVALIDITY")[1][0].decode() != d["validity"]:
                    return jsonify(error="The mailbox changed. Scan again first."), 409
                if not trash or "MOVE" not in box.capabilities:
                    return jsonify(error="This server can't safely move mail to Trash."), 400
                ok = box.uid("MOVE", ",".join(uids), trash)[0] == "OK"
                return (jsonify(moved=len(uids)) if ok else
                        (jsonify(error="The server refused to move the emails."), 400))
            finally:
                box.logout()
        except (imaplib.IMAP4.error, OSError):
            return jsonify(error="Could not move the emails. Scan again and retry."), 400
