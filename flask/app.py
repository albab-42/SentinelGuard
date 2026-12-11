from importlib import metadata
from flask import Flask, request, jsonify, render_template, redirect, url_for, flash, get_flashed_messages
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import requests
from flask_cors import CORS
import pandas as pd
import email
import re
import tensorflow as tf
import pickle
from tensorflow.keras.preprocessing.text import Tokenizer
from tensorflow.keras.preprocessing.sequence import pad_sequences
import string
from nltk.corpus import stopwords
from werkzeug.utils import secure_filename
import storage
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


def makeTokens(f):
    tkns_BySlash = str(f.encode('utf-8')).split('/')
    total_Tokens = []
    for i in tkns_BySlash:
        tokens = str(i).split('-')
        tkns_ByDot = []
        for j in range(0,len(tokens)):
            temp_Tokens = str(tokens[j]).split('.')
            tkns_ByDot = tkns_ByDot + temp_Tokens
        total_Tokens = total_Tokens + tokens + tkns_ByDot
    total_Tokens = list(set(total_Tokens))
    if 'com' in total_Tokens:
        total_Tokens.remove('com')
    return total_Tokens

# Function to load datasets
#def load_datasets():
 #   phishing_data = pd.read_csv("emails.csv")
  #  url_data = pd.read_csv("urldata.csv")
   # return phishing_data, url_data

# Function to load pre-trained models
TEXT_MODEL_PATH = os.path.join(BASE_DIR, 'text_model.h5')
TOKENIZER_PATH = os.path.join(BASE_DIR, 'tokenizer.pickle')


def load_models():
    # url_detector.pkl is no longer loaded: it only contains a TF-IDF vectorizer (no classifier),
    # nothing used it, and unpickling a 29 MB file at startup is an unnecessary risk.
    # Pickle files execute code when loaded - only ever load model files from this project.
    phishing_model = tf.keras.models.load_model(TEXT_MODEL_PATH)
    url_model = None
    with open(TOKENIZER_PATH, 'rb') as handle:
        tokenizer = pickle.load(handle)
    return phishing_model, url_model, tokenizer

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
    fetch_emails_in_background()
    return redirect(url_for('index'))

#---------------------------------------------------------------------------------------------------KEMAIL MODELS--------------------------------------------------------------------------------------------------------------------------------

def safe_encode(text):
    if not text:
        return 'Unknown'
    try:
        return text.encode('utf-8', errors='ignore').decode('utf-8')
    except Exception as e:
        print(f"Encoding error: {e}")
        return 'Encoding Error'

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
    Extract relevant fields from the Gmail API message object.
    """
    headers = msg.get('payload', {}).get('headers', [])
    
    # Helper function to fetch header values
    def get_header_value(header_name):
        return next((header['value'] for header in headers if header['name'].lower() == header_name.lower()), 'Unknown')

    # Helper function to truncate lengthy strings
    def truncate_field(value, limit=120):
        if isinstance(value, str) and len(value) > limit:
            return value[:limit] + "..."
        return value

    # Extract fields
    from_field = truncate_field(get_header_value('From'))
    return_path = truncate_field(get_header_value('Return-Path'))
    spf = truncate_field(get_header_value('Received-SPF'))
    dkim = truncate_field(get_header_value('ARC-Authentication-Results'))
    received = truncate_field(get_header_value('Received'))
    subject_field = truncate_field(get_header_value('Subject'))

    # Extract domain from 'From' field
    if from_field != 'Unknown' and '@' in from_field:
        domain = from_field.split('@')[-1].split('>')[0].strip()
    else:
        domain = 'Unknown'

    # Internal date
    date_field = msg.get('internalDate', None)
    date_str = (
        datetime.datetime.fromtimestamp(int(date_field) / 1000).strftime('%Y-%m-%d %H:%M:%S')
        if date_field else 'Unknown'
    )

    # Snippet
    email_body = truncate_field(msg.get('snippet', 'No Snippet'))

    # Create the email dictionary
    email_data = {
        'id': msg.get('id', 'Unknown'),
        'snippet': email_body,
        'date': date_str,
        'from': from_field,
        'subject': subject_field,
        'return_path': return_path,
        'domain': domain,
        'spf': spf,
        'dkim': dkim,
        'received': received,
        'is_phishing': False
    }

    return email_data

def fetch_emails_in_background():
    """
    Fetch the last 20 emails from Gmail, process them, and store them in the database.
    """
    try:
        # Ensure credentials are available
        credentials = Credentials(**session['credentials'])
        service = build('gmail', 'v1', credentials=credentials)

        # Fetch the last 20 messages
        results = service.users().messages().list(userId='me', maxResults=20, labelIds=['INBOX']).execute()
        messages = results.get('messages', [])

        # Remove all existing emails to avoid duplicates (single local user per install)
        storage.clear_emails()

        for message in messages:
            try:
                # Fetch the full message details
                msg = service.users().messages().get(userId='me', id=message['id'], format='full').execute()

                # Extract email fields using the updated function
                email_data = extract_email_fields(msg)

                # Perform phishing analysis
                analyzed_email = analyze_email(email_data)

                # Insert into the email collection (upsert to handle duplicates)
                storage.upsert_email(analyzed_email)

                # If the email is phishing, analyze its metadata and store it
                metadata_entry = {
                        "email_id": analyzed_email['id'],
                        "from": analyzed_email.get('from', 'Unknown'),
                        "return_path": analyzed_email.get('return_path', 'Unknown'),
                        "domain": analyzed_email.get('domain', 'Unknown'),
                        "subject": analyzed_email.get('subject', 'No Subject'),
                        "received": analyzed_email.get('received', 'Unknown'),
                        "spf": analyzed_email.get('spf', 'Unknown'),
                        "dkim": analyzed_email.get('dkim', 'Unknown'),
                        "snippet": analyzed_email.get('snippet', 'No Snippet'),
                        "timestamp": datetime.datetime.now(),
                        "result": ("does not match with phishing data"),
                        "reason": ("No significant match found."),
                    }
                storage.add_metadata_log(metadata_entry)
                if analyzed_email['is_phishing']:
                    metadata_analysis = analyze_email_metadata(analyzed_email)
                    metadata_entry = {
                        "result": metadata_analysis.get('match_status', 'Unknown'),
                        "reason": metadata_analysis.get('reason', 'Unknown'),
                    }
                    # Insert the metadata into the metadata collection
                    storage.add_phishing_metadata(metadata_entry)
                    storage.add_alert(metadata_entry)
            except Exception as e:
                print(f"Error processing email ID {message.get('id', 'Unknown')}: {e}")
        
        print("Emails processed and stored in the database.")
    except Exception as e:
        print(f"Error in fetch_emails_in_background: {e}")



def analyze_email(email_data):
    email_body = email_data.get('body', '')
    email_sequences = tokenizer.texts_to_sequences([email_body])
    if not email_sequences or not email_sequences[0]:  # Handle empty sequences
        email_sequences = [[0]]
    email_padded = pad_sequences(email_sequences, maxlen=200)
    is_phishing_email = (phishing_model.predict(email_padded)[0][0] < 0.5)
    email_data['is_phishing'] = bool(is_phishing_email)

    # Extract URLs and analyze them
    #urls = extract_urls(email_body)
  #  url_results = []
    #for url in urls:
       # preprocessed_url = preprocess_url(url)
       # is_phishing_url = url_model.predict([preprocessed_url])[0]
        #url_results.append({
       #     'url': url,
       #     'is_phishing': bool(is_phishing_url)
      #  })
  #  email_data['urls'] = url_results

    # Prepare metadata entry
    print(is_phishing_email)
    if is_phishing_email:
        metadata_analysis = analyze_email_metadata(email_data)
        metadata_entry = {
            "email_id": email_data['id'],
            "threadId": email_data.get('threadId', 'Unknown'),
            "labelIds": email_data.get('labelIds', []),
            "sizeEstimate": email_data.get('sizeEstimate', 0),
            "from": email_data.get('from', 'Unknown'),
            "received": email_data.get('received', 'Unknown'),
            "subject": email_data.get('subject', 'No Subject'),
            "snippet": email_data.get('snippet', 'No Snippet'),
            "headers": email_data.get('headers', []),
            "spf": email_data.get('spf', 'Unknown'),
            "dkim": email_data.get('dkim', 'Unknown'),
            "ip_addresses": email_data.get('ip_addresses', []),
            "timestamp": datetime.datetime.now(),
            "result": metadata_analysis.get('match_status', 'Unknown'),
            "reason": metadata_analysis.get('reason', 'Unknown')
        }
        storage.add_phishing_metadata(metadata_entry)

    # Metadata entry is stored only if the email is flagged as phishing
   

    return email_data


def analyze_email_metadata(email_data):
    analysis_result = {
        "is_suspicious": email_data.get('is_phishing'),
        "match_status": "does not match with phishing data",
        "confidence_score": 0,
        "matched_fields": [],
        "reason": "No significant match found."
    }

    fields_to_check = ['from', 'received', 'spf', 'dkim', 'ip_addresses']
    field_weights = {
        'from': 1,
        'received': 1,
        'spf': 2,
        'dkim': 2,
        'ip_addresses': 1
    }

    max_possible_score = sum(field_weights.values())

    # Fetch only the last 100 records sorted by timestamp
    recent_records = storage.recent_phishing_metadata(100)

    for record in recent_records:
        match_count = 0
        matched_fields = []

        # Compare fields between email data and database records
        for field in fields_to_check:
            if email_data.get(field) and record.get(field):
                if email_data[field] == record[field]:
                    match_count += field_weights.get(field, 1)
                    matched_fields.append(field)

        confidence_score = (match_count / max_possible_score) * 100
        if confidence_score > analysis_result['confidence_score']:
            analysis_result['confidence_score'] = confidence_score
            analysis_result['matched_fields'] = matched_fields
            analysis_result['reason'] = f"Matched fields: {', '.join(matched_fields)}"

    # Determine the match status based on the confidence score
    if analysis_result['confidence_score'] > 30:
        analysis_result['is_suspicious'] = True
        analysis_result['match_status'] = "phishing"
    elif analysis_result['confidence_score'] > 0:
        analysis_result['is_suspicious'] = True
        analysis_result['match_status'] = "could be phishing"

    # Set default confidence score and reason for non-phishing emails
    if email_data.get('is_phishing', False):
        analysis_result['confidence_score'] = 100
        analysis_result['reason'] = "Flagged as phishing based on model prediction"
    else:
        analysis_result['confidence_score'] = 0
        analysis_result['reason'] = "Not flagged as phishing"

    return analysis_result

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
def manual_check():
    if request.method == 'POST':
        input_data = request.form['manualInput']
        phishing_prob = detect_phishing(input_data, phishing_model, tokenizer)
        input_features, vectorizer = preprocess_url(input_data)
        #url_prob = detect_url(input_data, url_model, vectorizer, pd.DataFrame())
        if phishing_prob > 0.9:
            print("The message is predicted to be phishing.")
        else:
            print("The message is predicted to be not phishing.")
        return render_template('manual_check.html', phishing_prob=phishing_prob ,input_data=input_data)
    
    return render_template('manual_check.html')


live_traffic_data = [
    # Sample data to test
    {'url': 'http://example.com', 'timestamp': '2024-09-30 12:00:00', 'status_code': 200, 'response_time': '120ms'},
    {'url': 'http://another-site.com', 'timestamp': '2024-09-30 12:01:00', 'status_code': 404, 'response_time': '150ms'},
]
    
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

# Helper functions
def extract_urls(text):
    url_regex = re.compile(r'http[s]?://\S+')
    return url_regex.findall(text)

def extract_email_data(details):
    return {
        'domain': extract_domain(details.get('url')),
        'ip': details.get('ip', 'Unavailable'),
        'subject': extract_subject(details.get('responseBody', '')),
        'date': details.get('timestamp', ''),
        'phishing': 'Unknown'
    }

def extract_domain(url):
    try:
        domain = re.search(r'://(www\.)?([^/]+)', url).group(2)
        return domain
    except:
        return 'Unknown'


def extract_subject(response_body):
    match = re.search(r'Subject:\s*(.*)', response_body, re.IGNORECASE)
    return match.group(1) if match else 'No Subject'

def preprocess_text(text):
    stop_words = set(stopwords.words('english'))
    text = text.translate(str.maketrans('', '', string.punctuation))
    text = text.lower()
    text = ' '.join([word for word in text.split() if word not in stop_words])
    return text

def detect_phishing(input_text, model, tokenizer):
    input_sequences = tokenizer.texts_to_sequences([input_text])
    input_padded = pad_sequences(input_sequences, maxlen=200)
    phishing_prob = model.predict(input_padded)[0][0]
    return phishing_prob


@app.route('/refresh_emails', methods=['POST'])
@login_required
def refresh_emails():
    try:
        # Fetch new emails
        fetch_emails_in_background()

        # Fetch the most recent email entry
        latest_email = storage.latest_email()

        if latest_email:
            # Force the first email fetched to be flagged as phishing
            # (pre-existing demo behaviour - scheduled for removal in Phase 2 step 2)
            storage.set_email_phishing(latest_email['id'], True)

        return jsonify({'status': 'success', 'message': 'Emails refreshed successfully.'}), 200
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

    
def preprocess_url(url):
    url_features = {
        'length': len(url),
        'num_digits': sum(char.isdigit() for char in url),
        'num_letters': sum(char.isalpha() for char in url),
        'num_special_chars': sum(not char.isalnum() for char in url)
    }
    with open(TOKENIZER_PATH, 'rb') as handle:
        vectorizer = pickle.load(handle)
    input_features = vectorizer.transform([url])
    return input_features, vectorizer

def detect_url(url, model, vectorizer, url_data):
    input_features = preprocess_url(url)
    prediction = model.predict(input_features)
    return prediction[0]

def get_geolocation(ip_address):
    try:
        response = requests.get(f'https://ipapi.co/{ip_address}/json/', timeout=HTTP_TIMEOUT)
        return response.json()
    except Exception as e:
        print(f"Error getting geolocation for IP {ip_address}: {e}")
        return {'error': str(e)}

if __name__ == '__main__':  
    phishing_model, url_model, tokenizer = load_models()
    # Debug mode is OFF unless FLASK_DEBUG=1 is set in flask/.env (never enable it on a shared network).
    debug_mode = os.getenv('FLASK_DEBUG', '0') == '1'
    # Bound to localhost only: the dashboard and API are not reachable from other machines.
    app.run(host='127.0.0.1', port=int(os.getenv('PORT', '5000')), debug=debug_mode, use_reloader=False)