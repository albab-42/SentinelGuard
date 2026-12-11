from importlib import metadata
from flask import Flask, request, jsonify, render_template, redirect, url_for, flash, get_flashed_messages
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import requests
from flask_cors import CORS
import re
from werkzeug.utils import secure_filename
import storage
import email_analysis
from flask import session
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from google.oauth2.credentials import Credentials 
from flask import Flask, request, session
import os
import html
import datetime
import hashlib
from dotenv import load_dotenv


#---------------------------------------------------------------------------------------------------CONFIG AND SECRETS--------------------------------------------------------------------------------------------------------------------------------
# All paths are relative to this file so the project runs from any folder / machine.
# Secrets come ONLY from flask/.env (git-ignored). See flask/.env.example.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))

MAX_SEQUENCE_LENGTH = 3000  # Define the maximum sequence length

app = Flask(__name__)

_secret_key = os.getenv('SECRET_KEY')
if not _secret_key:
    import secrets as _secrets
    _secret_key = _secrets.token_hex(32)
    print("WARNING: SECRET_KEY not set in flask/.env - using a temporary key; logins reset on restart.")
app.secret_key = _secret_key
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    MAX_CONTENT_LENGTH=32 * 1024 * 1024,  # 32 MB = VirusTotal's standard upload limit
)

# Only the extension and the local dashboard may call the API cross-origin.
CORS(app, origins=[r"chrome-extension://.*", "http://127.0.0.1:5000", "http://localhost:5000"])

CLIENT_SECRETS_FILE = os.getenv('GOOGLE_CLIENT_SECRETS_FILE') or os.path.join(BASE_DIR, 'client_secret.json')
if not os.path.isabs(CLIENT_SECRETS_FILE):
    CLIENT_SECRETS_FILE = os.path.join(BASE_DIR, CLIENT_SECRETS_FILE)
SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
# Google's OAuth library refuses plain-http redirects; allowed here ONLY because the app
# is bound to 127.0.0.1 (see app.run at the bottom of this file).
os.environ.setdefault('OAUTHLIB_INSECURE_TRANSPORT', '1')

UPLOAD_FOLDER = os.path.join(BASE_DIR, 'upload')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)  # Ensure upload folder exists

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY") or os.getenv("API_KEY")
if not VIRUSTOTAL_API_KEY:
    print("WARNING: VIRUSTOTAL_API_KEY not set in flask/.env - file/URL scanning will fail.")
VIRUSTOTAL_UPLOAD_URL = "https://www.virustotal.com/api/v3/files"
VIRUSTOTAL_FILE_LOOKUP_URL = "https://www.virustotal.com/api/v3/files/"
VIRUSTOTAL_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/"
VIRUSTOTAL_URL_SCAN_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
HTTP_TIMEOUT = (10, 60)  # (connect, read) seconds for every outbound request

#---------------------------------------------------------------------------------------------------LOGIN AND MODELS--------------------------------------------------------------------------------------------------------------------------------
# Accounts are created through /register; there is no built-in default account.


# Email/text model: TF-IDF + Logistic Regression, trained by backend/email_model/train_email_model.py.
# (The old Keras LSTM text_model.h5 + tokenizer.pickle were a mismatched pair and are no longer used;
#  url_detector.pkl contained only a vectorizer and was never used.)
email_model = None


def load_models():
    global email_model
    email_model = email_analysis.load_email_model()
    return email_model

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
class User(UserMixin):
    def __init__(self, username, password_hash):
        self.id = username
        self.password_hash = password_hash

    def get_id(self):
        return self.id

@login_manager.user_loader
def load_user(username):
    user_data = storage.get_user(username)
    if user_data:
        return User(username, user_data['password_hash'])
    return None

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # Debug logging
        print(f"Attempting to register user: {username}")

        if not storage.create_user(username, generate_password_hash(password)):
            flash('Username already exists!', 'danger')
            return redirect(url_for('register'))
        print(f"User {username} successfully registered")
        flash('Registration successful!', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        print(f"Attempting login for user: {username}")
        user = load_user(username)
        
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            print(f"Login successful for user: {username}")
            flash('Login successful!', 'success')
            flow = Flow.from_client_secrets_file(CLIENT_SECRETS_FILE, scopes=SCOPES)
            flow.redirect_uri = url_for('oauth2callback', _external=True)
            authorization_url, state = flow.authorization_url(access_type='offline', include_granted_scopes='true')
            session['state'] = state  # Store state in session
            return redirect(authorization_url)
        else:
            print(f"Login failed for user: {username}")
            flash('Invalid username or password', 'danger')

    return render_template('login.html')

@app.route('/logout')
def logout():
    logout_user()
    session.clear()  # also forgets the Gmail authorisation for this browser session
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))

@app.route('/index')
@login_required
def index():
    messages = get_flashed_messages(with_categories=True)
    return render_template('index.html', messages=messages)

@app.route('/oauth2callback')
def oauth2callback():
    print(f"Session State: {session.get('state')}")
    if 'state' not in session:
        flash('State not found in session. Please try again.', 'danger')
        return redirect(url_for('login'))
    flow = Flow.from_client_secrets_file(CLIENT_SECRETS_FILE, scopes=SCOPES, state=session['state'])
    flow.redirect_uri = url_for('oauth2callback', _external=True)
    authorization_response = request.url
    try:
        flow.fetch_token(authorization_response=authorization_response)
    except Exception as e:
        flash(f'Failed to fetch token: {e}', 'danger')
        return redirect(url_for('login'))
    credentials = flow.credentials
    session['credentials'] = credentials_to_dict(credentials)
    try:
        fetch_emails_in_background()
    except Exception as e:
        print(f"Initial Gmail fetch failed: {e}")
        flash('Connected to Gmail, but fetching emails failed. Use "Refresh Emails" to retry.', 'danger')
    return redirect(url_for('index'))

#---------------------------------------------------------------------------------------------------KEMAIL MODELS--------------------------------------------------------------------------------------------------------------------------------

def credentials_to_dict(credentials):
    return {
        'token': credentials.token,
        'refresh_token': credentials.refresh_token,
        'token_uri': credentials.token_uri,
        'client_id': credentials.client_id,
        'client_secret': credentials.client_secret,
        'scopes': credentials.scopes
    } 
    



def extract_email_fields(msg):
    """
    Extract the fields shown in the dashboard plus the full body text (used only for scoring,
    never stored) from a Gmail API message object (format='full').
    """
    payload = msg.get('payload', {}) or {}
    raw_headers = {}
    for header in payload.get('headers', []) or []:
        raw_headers.setdefault(header.get('name', ''), header.get('value', ''))
    headers_lower = {k.lower(): v for k, v in raw_headers.items()}

    def get_header_value(header_name):
        return headers_lower.get(header_name.lower(), 'Unknown')

    # Helper function to truncate lengthy strings (display only)
    def truncate_field(value, limit=120):
        if isinstance(value, str) and len(value) > limit:
            return value[:limit] + "..."
        return value

    from_field = get_header_value('From')
    _, from_addr = email_analysis.sender_address(from_field)

    date_field = msg.get('internalDate', None)
    date_str = (
        datetime.datetime.fromtimestamp(int(date_field) / 1000).strftime('%Y-%m-%d %H:%M:%S')
        if date_field else 'Unknown'
    )

    return {
        'id': msg.get('id', 'Unknown'),
        'snippet': truncate_field(html.unescape(msg.get('snippet', '') or 'No Snippet')),
        'date': date_str,
        'from': truncate_field(from_field),
        'subject': truncate_field(get_header_value('Subject')),
        'return_path': truncate_field(get_header_value('Return-Path')),
        'domain': email_analysis.domain_of(from_addr) or 'Unknown',
        'spf': truncate_field(get_header_value('Received-SPF')),
        'dkim': truncate_field(get_header_value('Authentication-Results')
                               if 'authentication-results' in headers_lower
                               else get_header_value('ARC-Authentication-Results')),
        'received': truncate_field(get_header_value('Received')),
        # not stored - used for analysis only:
        '_headers': raw_headers,
        '_body': email_analysis.extract_gmail_body(payload),
        'is_phishing': False,
    }


def fetch_emails_in_background():
    """
    Fetch the last 20 emails from Gmail, analyse them, and store the results locally.
    Returns the number of emails processed; raises if Gmail is not connected.
    """
    if 'credentials' not in session:
        raise RuntimeError("Gmail is not connected - log in again to authorise Gmail access.")
    credentials = Credentials(**session['credentials'])
    service = build('gmail', 'v1', credentials=credentials)

    results = service.users().messages().list(userId='me', maxResults=20, labelIds=['INBOX']).execute()
    messages = results.get('messages', [])

    # Remove all existing emails to avoid duplicates (single local user per install)
    storage.clear_emails()

    processed = 0
    for message in messages:
        try:
            msg = service.users().messages().get(userId='me', id=message['id'], format='full').execute()
            analyzed_email = analyze_email(extract_email_fields(msg))
            store_email_analysis(analyzed_email)
            processed += 1
        except Exception as e:
            print(f"Error processing email ID {message.get('id', 'Unknown')}: {e}")

    print(f"{processed} emails processed and stored.")
    return processed


def analyze_email(email_data):
    """Score one email with the content model and the header checks (no fabricated values)."""
    text = email_analysis.model_input(email_data.get('subject'), email_data.get('_body') or email_data.get('snippet'))
    probability = email_analysis.spam_probability(email_model, text)
    header_result = email_analysis.analyze_headers(email_data.get('_headers', {}),
                                                   storage.recent_phishing_metadata(5000))

    content_flag = probability >= email_analysis.SPAM_THRESHOLD
    header_flag = header_result['verdict'] == 'phishing'

    reasons = []
    if content_flag:
        reasons.append(f"Content model: {probability:.0%} likely spam/phishing")
    if header_result['verdict'] != 'clean':
        reasons.extend(header_result['reasons'])

    email_data['spam_score'] = round(probability, 4)
    email_data['header_verdict'] = header_result['verdict']
    email_data['header_score'] = header_result['score']
    email_data['is_phishing'] = bool(content_flag or header_flag)
    email_data['reasons'] = reasons or ["No warning signs found"]
    email_data['_header_result'] = header_result
    return email_data


def store_email_analysis(analyzed_email):
    """Persist the analysed email, its header-analysis log row and (if flagged) an alert."""
    header_result = analyzed_email.pop('_header_result', {})
    analyzed_email.pop('_headers', None)
    analyzed_email.pop('_body', None)          # full body text is never stored
    storage.upsert_email(analyzed_email)

    storage.add_metadata_log({
        "email_id": analyzed_email['id'],
        "from": analyzed_email.get('from', 'Unknown'),
        "return_path": analyzed_email.get('return_path', 'Unknown'),
        "domain": analyzed_email.get('domain', 'Unknown'),
        "subject": analyzed_email.get('subject', 'No Subject'),
        "received": analyzed_email.get('received', 'Unknown'),
        "spf": header_result.get('spf', 'none'),
        "dkim": header_result.get('dkim', 'none'),
        "dmarc": header_result.get('dmarc', 'none'),
        "timestamp": datetime.datetime.now(),
        "result": header_result.get('verdict', 'unknown'),
        "reason": "; ".join(header_result.get('reasons', [])),
    })

    if analyzed_email['is_phishing']:
        storage.add_alert({
            "title": f"Suspicious email from {analyzed_email.get('from', 'Unknown')}",
            "description": f"Subject: {analyzed_email.get('subject', '')} - " + "; ".join(analyzed_email['reasons']),
            "date": analyzed_email.get('date', ''),
            "status": "Phishing" if analyzed_email.get('header_verdict') == 'phishing' or analyzed_email['spam_score'] >= 0.9 else "Suspicious",
            "email_id": analyzed_email['id'],
        })


@app.route('/metadata_logs', methods=['GET'])
@login_required
def metadata_logs():
    try:
        metadata_list = storage.recent_metadata_logs(15)
        return render_template('metadata_logs.html', metadata_logs=metadata_list)
    except Exception as e:
        print(f"Error retrieving metadata logs: {e}")
        return jsonify(status='error', message=str(e)), 500

@app.route('/email_logs', methods=['GET'])
@login_required
def email_logs():
    try:
        emails = storage.list_emails()  # newest first
        return render_template('email_logs.html', emails=emails)
    except Exception as e:
        print(f"Error retrieving email logs: {e}")
        return jsonify(status='error', message=str(e)), 500

@app.route('/get_emails', methods=['GET'])
@login_required
def get_emails():
    try:
        emails = storage.list_emails()  # newest first
        return jsonify({'emails': emails}), 200
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500



@app.route('/alerts')
@login_required
def alerts():
    try:
        phishing_alerts = storage.recent_alerts(50)
        return render_template('alerts.html', alert=phishing_alerts)
    except Exception as e:
        print(f"Error retrieving alerts: {e}")
        return jsonify(status='error', message=str(e)), 500



@app.route('/manual_check', methods=['GET', 'POST'])
@login_required
def manual_check():
    if request.method == 'POST':
        input_data = (request.form.get('manualInput') or '').strip()
        if not input_data:
            flash('Paste some email or message text to check.', 'danger')
            return render_template('manual_check.html')
        input_data = input_data[:email_analysis.MAX_BODY_CHARS]
        phishing_prob = email_analysis.spam_probability(email_model, input_data)
        is_phishing = phishing_prob >= email_analysis.SPAM_THRESHOLD
        return render_template('manual_check.html', phishing_prob=phishing_prob,
                               is_phishing=is_phishing, input_data=input_data)

    return render_template('manual_check.html')


live_traffic_data = []  # newest captured requests (in memory); full history is in SQLite
    
#---------------------------------------------------------------------------------------------------LIVE TRAFFIC--------------------------------------------------------------------------------------------------------------------------------
#-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

@app.route('/capture', methods=['GET', 'POST'])
@login_required
def capture():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(status='error', message='Expected a JSON body'), 400
        url = data.get('url')
        method = data.get('methodType', 'Unknown')
        source_ip = data.get('sourceIp', 'Unavailable')
        destination_ip = data.get('destinationIp', 'Unknown')
        timestamp = data.get('timestamp')
        user_agent = data.get('userAgent', 'Unknown')
        status_code = data.get('responseStatus', 200)
        response_time = data.get('responseTime', 100)

        if not url or not method:
            return jsonify(status='error', message='Missing URL or method'), 400
        

        #url_features = vectorizer.transform([url])

        # Then use the model to predict based on the transformed features
       # is_phishing_url = url_model.predict(url_features)[0]

        # Insert the data into the database
        try:
            storage.add_traffic({
                'url': url,
                'source_ip': source_ip,
                'destination_ip': destination_ip,
                'timestamp': timestamp,
                'user_agent': user_agent,
                'status_code': status_code,
                'response_time': response_time,
                #'is_phishing': bool(is_phishing_url)
            })
        except Exception as e:
            print(f"Failed to insert traffic data: {e}")
         
        # Append to live traffic data
        
        live_traffic_data.append({
            'timestamp': timestamp,
            'url': url,
            'source_ip': source_ip,
            'destination_ip': destination_ip,
            'status_code': status_code,
            'response_time': response_time,
            #'is_phishing': bool(is_phishing_url)
        })
        del live_traffic_data[:-200]  # keep only the newest 200 in memory (full history is in SQLite)
        return jsonify(status='success'), 200
    except Exception as e:
        print(f"Error capturing data: {e}")
        return jsonify(status='error', message=str(e)), 500

last_fetch_time = 0  # Global variable to store the last fetch timestamp
FETCH_INTERVAL = 40  # Fetch interval in seconds

    
@app.route('/url_logs', methods=['GET'])
@login_required
def url_logs():
    try:
        urls = storage.list_traffic(1000)  # newest 1000 URL logs
        return render_template('url_logs.html', urls=urls)  # Render the 'url_logs.html' template with the data
    except Exception as e:
        print(f"Error retrieving URL logs: {e}")
        return jsonify(status='error', message=str(e)), 500


@app.route('/live_traffic')
@login_required
def live_traffic():
    try:
        return jsonify(live_traffic_data=live_traffic_data), 200
    except Exception as e:
        print(f"Error retrieving live traffic: {e}")
        return jsonify(status='error', message=str(e)), 500
    
@app.route('/malware_check', methods=['GET'])
@login_required
def malware_check():
    return render_template('malware_check.html')
    
@app.route('/stats', methods=['GET', 'POST'])
@login_required
def stats():
    if request.method == 'POST':
        # Receive the JSON data from the request
        analysis_data = request.get_json(silent=True)  # Get data sent from frontend

        # Send a JSON response back to the frontend
        return render_template('stats.html', analysis_data= analysis_data )
    
    # If it's a GET request, render the HTML template
    return render_template('stats.html')
    
def compute_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(65536), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def _scan_response(source, sha256, analysis_id, stats, meta):
    """Single response shape for every file-scan outcome (read by templates/stats.html)."""
    return {
        "from": source,
        "data": {
            "analysis_id": analysis_id,
            "sha256": sha256,
            "result": "malicious" if (stats or {}).get('malicious', 0) > 0 else "benign",
        },
        "details": {"stats": stats or {}, "meta": meta or {}},
    }


@app.route('/upload', methods=['POST'])
@app.route('/check_file', methods=['POST'])  # old duplicate endpoint, now the same safe handler
@login_required
def upload_file():
    import tempfile
    import time
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400
    if not VIRUSTOTAL_API_KEY:
        return jsonify({"error": "VirusTotal API key is not configured on the server"}), 503

    # Never use the client-supplied name as a path: save under a random temp name in upload/.
    safe_name = secure_filename(file.filename) or "upload.bin"
    fd, file_path = tempfile.mkstemp(dir=UPLOAD_FOLDER, suffix=".tmp")
    os.close(fd)
    try:
        file.save(file_path)
        file_hash = compute_sha256(file_path)

        # 1) Local cache
        cached = storage.get_file_scan(file_hash)
        if cached:
            details = cached["details"]
            return jsonify(_scan_response("cache", file_hash, cached["analysis_id"],
                                          details.get("stats"), details.get("meta"))), 200

        headers = {"accept": "application/json", "x-apikey": VIRUSTOTAL_API_KEY}

        # 2) Hash lookup first - if VirusTotal already knows the file, the file itself is never uploaded.
        lookup = requests.get(f"{VIRUSTOTAL_FILE_LOOKUP_URL}{file_hash}", headers=headers, timeout=HTTP_TIMEOUT)
        if lookup.status_code == 200:
            attributes = lookup.json().get('data', {}).get('attributes', {})
            stats = attributes.get('last_analysis_stats', {})
            meta = {k: attributes.get(k) for k in ('md5', 'sha1', 'sha256')}
            result = _scan_response("virustotal_lookup", file_hash, file_hash, stats, meta)
            storage.save_file_scan(file_hash, file_hash, result["data"]["result"], result["details"])
            return jsonify(result), 200

        # 3) Unknown file: upload it and poll for the analysis.
        with open(file_path, "rb") as f:
            files = {"file": (safe_name, f, "application/octet-stream")}
            upload_response = requests.post(VIRUSTOTAL_UPLOAD_URL, files=files, headers=headers, timeout=HTTP_TIMEOUT)
        analysis_id = upload_response.json().get('data', {}).get('id')
        if not analysis_id:
            return jsonify({"error": "No analysis ID returned from VirusTotal"}), 502

        analysis_url = f"{VIRUSTOTAL_ANALYSIS_URL}{analysis_id}"
        analysis_result = {}
        completed = False
        for _ in range(10):
            response = requests.get(analysis_url, headers=headers, timeout=HTTP_TIMEOUT)
            analysis_result = response.json()
            if analysis_result.get('data', {}).get('attributes', {}).get('status') == "completed":
                completed = True
                break
            time.sleep(5)

        if not completed:
            # Do NOT cache or report "benign" for an analysis that has not finished.
            return jsonify({"status": "pending", "analysis_id": analysis_id,
                            "error": "VirusTotal is still analysing this file - try again in a minute."}), 202

        stats = analysis_result['data']['attributes'].get('stats', {})
        file_info = analysis_result.get('meta', {}).get('file_info', {})
        meta = {k: file_info.get(k) for k in ('md5', 'sha1', 'sha256')}
        result = _scan_response("virustotal", file_hash, analysis_id, stats, meta)
        storage.save_file_scan(file_hash, analysis_id, result["data"]["result"], result["details"])
        return jsonify(result), 200

    except requests.RequestException as e:
        print(f"VirusTotal request failed: {e}")
        return jsonify({"error": "Could not reach VirusTotal"}), 502
    except Exception as e:
        print(f"Error during file analysis: {e}")
        return jsonify({"error": "File analysis failed"}), 500
    finally:
        # Uploaded files are never kept on disk.
        try:
            os.remove(file_path)
        except OSError:
            pass


# URL Analysis Route
@app.route('/url_analysis', methods=['POST'])
@login_required
def url_analysis():
    """Route to handle URL analysis with VirusTotal"""
    import time
    body = request.get_json(silent=True) or {}
    url = body.get("url") if isinstance(body, dict) else None
    if not url or not isinstance(url, str) or len(url) > 2048:
        return jsonify({"error": "A URL (max 2048 characters) is required"}), 400
    if not VIRUSTOTAL_API_KEY:
        return jsonify({"error": "VirusTotal API key is not configured on the server"}), 503

    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}

        # Step 1: Submit the URL for analysis
        response = requests.post(VIRUSTOTAL_URL_SCAN_ENDPOINT, headers=headers, data={"url": url}, timeout=HTTP_TIMEOUT)
        if response.status_code != 200:
            return jsonify({"error": "Failed to submit URL for analysis"}), 502

        scan_data = response.json()
        analysis_id = scan_data.get('data', {}).get('id')
        if not analysis_id:
            return jsonify({"error": "Failed to get analysis ID from VirusTotal"}), 502

        # Step 2: Poll for analysis results (max ~60 s)
        analysis_url = f"{VIRUSTOTAL_ANALYSIS_URL}{analysis_id}"
        for _ in range(12):
            result_response = requests.get(analysis_url, headers=headers, timeout=HTTP_TIMEOUT)
            if result_response.status_code == 200:
                result_data = result_response.json()
                status = result_data.get("data", {}).get("attributes", {}).get("status")
                if status == "completed":
                    return jsonify(result_data)  # Return the completed analysis
            time.sleep(5)

        # If the analysis doesn't complete within the timeout
        return jsonify({"status": "pending", "analysis_id": analysis_id,
                        "error": "Analysis did not complete in time"}), 202

    except requests.RequestException as e:
        print(f"VirusTotal request failed: {e}")
        return jsonify({"error": "Could not reach VirusTotal"}), 502

@app.route('/refresh_emails', methods=['POST'])
@login_required
def refresh_emails():
    try:
        count = fetch_emails_in_background()
        flagged = sum(1 for e in storage.list_emails() if e.get('is_phishing'))
        return jsonify({'status': 'success',
                        'message': f'Checked {count} emails: {flagged} flagged as suspicious.'}), 200
    except RuntimeError as e:          # Gmail not connected
        return jsonify({'status': 'error', 'message': str(e)}), 401
    except Exception as e:
        print(f"Refresh failed: {e}")
        return jsonify({'status': 'error', 'message': 'Could not fetch emails from Gmail.'}), 502


# Models load once, when the app starts (works with "python app.py" and "flask run").
load_models()

if __name__ == '__main__':
    # Debug mode is OFF unless FLASK_DEBUG=1 is set in flask/.env (never enable it on a shared network).
    debug_mode = os.getenv('FLASK_DEBUG', '0') == '1'
    # Bound to localhost only: the dashboard and API are not reachable from other machines.
    app.run(host='127.0.0.1', port=int(os.getenv('PORT', '5000')), debug=debug_mode, use_reloader=False)
