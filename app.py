"""Flask demo for the fix (FR-6 / §6.3): upload a plain PDF, get it re-locked
with a random AES-256 passphrase, and see size + lock/unlock cost vs the legacy
approach.

    python app.py      # http://127.0.0.1:5000
"""
import io
import secrets

from flask import Flask, abort, render_template_string, request, send_file

from fix import generate_passphrase, measure, relock_pdf

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024    # 25 MB upload cap
_LOCKED = {}    # token -> (bytes, download_name); in-memory, demo only

FORM = """<!doctype html><meta charset=utf-8><title>Statement re-lock — the fix</title>
<h2>Re-lock a PDF statement with a strong passphrase</h2>
<p>Upload a <b>plain (unencrypted)</b> PDF. It is re-locked with AES-256 and a
random passphrase instead of a guessable personal-detail password.</p>
<form method=post action="/lock" enctype=multipart/form-data>
  <p><input type=file name=pdf accept="application/pdf" required></p>
  <p>Passphrase strength:
    <select name=words>
      <option value=4>4 words (~52 bits)</option>
      <option value=5>5 words (~65 bits)</option>
      <option value=6 selected>6 words (~77 bits)</option>
      <option value=7>7 words (~90 bits)</option>
      <option value=8>8 words (~103 bits)</option>
    </select></p>
  <p><button type=submit>Re-lock</button></p>
</form>"""

RESULT = """<!doctype html><meta charset=utf-8><title>Re-locked</title>
<h2>Re-locked with AES-256</h2>
<p>Passphrase (shown once — deliver it out of band):</p>
<p style="font-size:1.4em"><code>{{ passphrase }}</code> &nbsp; ({{ bits }} bits)</p>
<p><a href="/download/{{ token }}">Download the locked PDF</a></p>
<h3>Cost vs the legacy approach</h3>
<table border=1 cellpadding=6>
  <tr><th></th><th>scheme</th><th>size (bytes)</th><th>lock (s)</th><th>unlock (s)</th></tr>
  <tr><td>original</td><td>-</td><td>{{ m.original_bytes }}</td><td>-</td><td>-</td></tr>
  <tr><td>legacy</td><td>{{ m.legacy.scheme }}</td><td>{{ m.legacy.bytes }}</td>
      <td>{{ m.legacy.lock_s }}</td><td>{{ m.legacy.unlock_s }}</td></tr>
  <tr><td>fix</td><td>{{ m.fix.scheme }}</td><td>{{ m.fix.bytes }}</td>
      <td>{{ m.fix.lock_s }}</td><td>{{ m.fix.unlock_s }}</td></tr>
</table>
<p><small>In production the passphrase is never derived from personal data: the
bank shows it once in-app or sends it out of band (SMS/push), separate from the
emailed file. <a href="/">Lock another</a></small></p>"""


@app.get("/")
def index():
    return render_template_string(FORM)


@app.post("/lock")
def lock():
    f = request.files.get("pdf")
    if not f or not f.filename:
        abort(400, "choose a PDF to upload")
    try:
        n_words = int(request.form.get("words", 6))
    except ValueError:
        n_words = 6
    n_words = max(4, min(10, n_words))

    data = f.read()
    try:
        passphrase, bits = generate_passphrase(n_words)
        locked = relock_pdf(data, passphrase)
        m = measure(data, passphrase)
    except ValueError as e:
        abort(400, str(e))

    token = secrets.token_urlsafe(8)
    _LOCKED[token] = (locked, f.filename.rsplit(".", 1)[0] + ".locked.pdf")
    return render_template_string(RESULT, passphrase=passphrase, bits=bits, m=m, token=token)


@app.get("/download/<token>")
def download(token):
    item = _LOCKED.get(token)
    if not item:
        abort(404)
    data, name = item
    return send_file(io.BytesIO(data), mimetype="application/pdf",
                     as_attachment=True, download_name=name)


if __name__ == "__main__":
    app.run(port=5000)
