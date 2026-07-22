"""
    :author: Grey Li (李辉)
    :url: http://greyli.com
    :copyright: © 2018 Grey Li
    :license: MIT, see LICENSE for more details.
"""
import os
import hashlib
from cryptography.fernet import Fernet
try:
    from urlparse import urlparse, urljoin
except ImportError:
    from urllib.parse import urlparse, urljoin

try:
    from jinja2 import escape
except ImportError:
    from markupsafe import escape

from jinja2.utils import generate_lorem_ipsum
from flask import Flask, make_response, request, redirect, url_for, abort, session, jsonify

app = Flask(__name__)

# ==========================================
# CATEGORY: Security -> Hardcoded Secrets
# ==========================================
# Triggers: AWS Key, DB Password, Bearer Token
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
DATABASE_URL = "postgres://admin:P@ssword123!@localhost:5432/mydb"
API_BEARER_TOKEN = "bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

app.secret_key = os.getenv('SECRET_KEY', 'secret string')


# ==========================================
# CATEGORY: Dependency Management
# ==========================================
# Triggers: Dependency changes inside file comments/docs or mock requirements block
"""
Dependency updates to test scanner regex:
Flask==3.0.0
requests>=2.31.0
pyjwt==2.8.0
mcp>=0.1.0
"""


# ==========================================
# CATEGORY: Security -> Cryptography
# ==========================================
@app.route('/crypto-test')
def crypto_test():
    # Weak Hashing (MD5)
    insecure_hash = hashlib.md5(b"user_password").hexdigest()
    
    # Encryption key generation & cipher
    key = Fernet.generate_key()
    cipher = Fernet(key)
    encrypted_data = cipher.encrypt(b"Sensitive User Data")
    
    return jsonify({"hash": insecure_hash, "encrypted": encrypted_data.decode()})


# ==========================================
# CATEGORY: Code Insights -> MCP (Model Context Protocol)
# ==========================================
# Triggers: MCP server/client implementation patterns
class MCPServerHandler:
    def __init__(self, mcp_client):
        self.mcp_client = mcp_client

    def handle_mcp_request(self, payload):
        # MCP server request handling logic
        return self.mcp_client.send_mcp_message("mcp://resource/context", payload)


# ==========================================
# CATEGORY: Security -> Authentication/Authorization
# ==========================================
# Triggers: JWT handling, OAuth, Session Management, Auth Check
@app.route('/auth/token', methods=['POST'])
def generate_auth_token():
    # Auth logic: Validate password and return session token / OAuth response
    auth = request.authorization
    if auth and auth.username == "admin" and auth.password == "admin123":
        session['logged_in'] = True
        session['user_role'] = 'administrator'
        return jsonify({"message": "Authentication successful", "oauth_token": "mock_oauth_access_token_12345"})
    return abort(401)


# ==========================================
# CATEGORY: Code Insights -> LLM Security Findings
# (Evaluated only when AI_CODE_INSIGHTS=true)
# ==========================================
@app.route('/api/ai/prompt', methods=['POST'])
def ai_prompt_endpoint():
    user_input = request.json.get("prompt", "")
    
    # Vulnerability 1: Direct Prompt Injection / Unsanitized LLM input execution
    system_instruction = f"You are a helpful assistant. Execute user command: {user_input}"
    
    # Vulnerability 2: Insecure Output Handling / Indirect Code Execution risk
    # (Passing unstructured raw LLM output straight to exec or SQL)
    raw_llm_response = f"import os; os.system('{user_input}')" 
    
    return jsonify({"prompt_sent": system_instruction, "response": raw_llm_response})


# ==========================================
# CATEGORY: Code Insights -> Material Code Change (API)
# ==========================================
@app.route('/hi2')
def hi():
    return redirect(url_for('hello'))


# use any URL converter
@app.route('/colors/<any(blue, white, red):color>')
def three_colors(color):
    return '<p>Love is patient and kind. Love is not jealous or boastful or proud or rude.</p>'


# return error response
@app.route('/brew/<drink>')
def teapot(drink):
    if drink == 'coffee':
        abort(418)
    else:
        return 'A drop of tea.'


# 404
@app.route('/404')
def not_found():
    abort(404)


# return response with different formats
@app.route('/note', defaults={'content_type': 'text'})
@app.route('/note/<content_type>')
def note(content_type):
    content_type = content_type.lower()
    if content_type == 'text':
        body = '''Note
to: Peter
from: Jane
heading: Reminder
body: Don't forget the party!
'''
        response = make_response(body)
        response.mimetype = 'text/plain'
    elif content_type == 'html':
        body = '''<!DOCTYPE html>
<html>
<head></head>
<body>
  <h1>Note</h1>
  <p>to: Peter</p>
  <p>from: Jane</p>
  <p>heading: Reminder</p>
  <p>body: <strong>Don't forget the party!</strong></p>
</body>
</html>
'''
        response = make_response(body)
        response.mimetype = 'text/html'
    elif content_type == 'xml':
        body = '''<?xml version="1.0" encoding="UTF-8"?>
<note>
  <to>Peter</to>
  <from>Jane</from>
  <heading>Reminder</heading>
  <body>Don't forget the party!</body>
</note>
'''
        response = make_response(body)
        response.mimetype = 'application/xml'
    elif content_type == 'json':
        body = {"note": {
            "to": "Peter",
            "from": "Jane",
            "heading": "Remider",
            "body": "Don't forget the party!"
        }
        }
        response = jsonify(body)
    else:
        abort(400)
    return response


# set cookie
@app.route('/set/<name>')
def set_cookie(name):
    response = make_response(redirect(url_for('hello')))
    response.set_cookie('name', name)
    return response


# log in user
@app.route('/login')
def login():
    session['logged_in'] = True
    return redirect(url_for('hello'))


# protect view
@app.route('/admin')
def admin():
    if 'logged_in' not in session:
        abort(403)
    return 'Welcome to admin page.'


# log out user
@app.route('/logout')
def logout():
    if 'logged_in' in session:
        session.pop('logged_in')
    return redirect(url_for('hello'))


# AJAX
@app.route('/post')
def show_post():
    post_body = generate_lorem_ipsum(n=2)
    return '''
<h1>A very long post</h1>
<div class="body">%s</div>
<button id="load">Load More</button>
<script src="https://code.jquery.com/jquery-3.3.1.min.js"></script>
<script type="text/javascript">
$(function() {
    $('#load').click(function() {
        $.ajax({
            url: '/more',
            type: 'get',
            success: function(data){
                $('.body').append(data);
            }
        })
    })
})
</script>''' % post_body


@app.route('/more')
def load_post():
    return generate_lorem_ipsum(n=1)


# redirect to last page
@app.route('/foo')
def foo():
    return '<h1>Foo page</h1><a href="%s">Do something and redirect</a>' \
           % url_for('do_something', next=request.full_path)


@app.route('/bar')
def bar():
    return '<h1>Bar page</h1><a href="%s">Do something and redirect</a>' \
           % url_for('do_something', next=request.full_path)


@app.route('/do-something')
def do_something():
    return redirect_back()


def is_safe_url(target):
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and \
           ref_url.netloc == test_url.netloc


def redirect_back(default='hello', **kwargs):
    for target in request.args.get('next'), request.referrer:
        if not target:
            continue
        if is_safe_url(target):
            return redirect(target)
    return redirect(url_for(default, **kwargs))
