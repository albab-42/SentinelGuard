from flask import Flask, request, jsonify, render_template, redirect, url_for, flash, get_flashed_messages, session
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import requests
from flask_cors import CORS
import re
from werkzeug.utils import secure_filename
import storage
import email_analysis
import url_analysis as url_checks  # (module name differs: a route below is called url_analysis)
import mail_providers
import os
import hmac
import secrets
import time
import datetime
import hashlib
from urllib.parse import urlparse
from dotenv import load_dotenv


#---------------------------------------------------------------------------------------------------CONFIG AND SECRETS--------------------------------------------------------------------------------------------------------------------------------
# All paths are relative to this file so the project runs from any folder / machine.
# Secrets come ONLY from flask/.env (git-ignored). See flask/.env.example.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))

app = Flask(__name__)

_secret_key = os.getenv('SECRET_KEY')
if not _secret_key:
    _secret_key = secrets.token_hex(32)
    print("WARNING: SECRET_KEY not set in flask/.env - using a temporary key; logins reset on restart.")
app.secret_key = _secret_key
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    MAX_CONTENT_LENGTH=32 * 1024 * 1024,  # 32 MB = VirusTotal's standard upload limit
)

# Only the extension and the local dashboard may call the API cross-origin.
CORS(app, origins=[r"chrome-extension://.*", "http://127.0.0.1:5000", "http://localhost:5000"])

# Google's OAuth library refuses plain-http redirects; allowed here ONLY because the app
# is bound to 127.0.0.1 (see app.run at the bottom of this file).
os.environ.setdefault('OAUTHLIB_INSECURE_TRANSPORT', '1')


VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY") or os.getenv("API_KEY")
if not VIRUSTOTAL_API_KEY:
    print("WARNING: VIRUSTOTAL_API_KEY not set in flask/.env - file/URL scanning will fail.")
VIRUSTOTAL_UPLOAD_URL = "https://www.virustotal.com/api/v3/files"
VIRUSTOTAL_FILE_LOOKUP_URL = "https://www.virustotal.com/api/v3/files/"
VIRUSTOTAL_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/"
VIRUSTOTAL_URL_SCAN_ENDPOINT = "https://www.virustotal.com/api/v3/urls"
HTTP_TIMEOUT = (10, 60)  # (connect, read) seconds for every outbound request

#---------------------------------------------------------------------------------------------------CSRF PROTECTION--------------------------------------------------------------------------------------------------------------------------------
# Every state-changing request from the dashboard must carry the per-session token, either as a
# hidden form field "csrf_token" or an "X-CSRFToken" header (fetch calls). Templates get it via
# {{ csrf_token() }}. The /api/* endpoints are exempt: the extension authenticates them with a
# pairing token in the Authorization header (no cookies), which a forged cross-site request cannot add.
CSRF_EXEMPT_ENDPOINTS = {'static', 'favicon', 'api_ping', 'api_capture', 'api_page_verdict'}


def csrf_token():
    if '_csrf' not in session:
        session['_csrf'] = secrets.token_urlsafe(32)
    return session['_csrf']


app.jinja_env.globals['csrf_token'] = csrf_token


@app.template_filter('localtime')
def localtime_filter(value):
    """ISO timestamp (e.g. '2026-12-11T11:49:59.123Z' from the extension) -> local 'YYYY-MM-DD HH:MM:SS'."""
    if not value:
        return ''
    try:
        moment = datetime.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if moment.tzinfo is not None:
            moment = moment.astimezone()
        return moment.strftime('%Y-%m-%d %H:%M:%S')
    except ValueError:
        return str(value)[:19].replace('T', ' ')


@app.before_request
def csrf_protect():
    if not app.config.get('CSRF_ENABLED', True):  # only ever disabled by automated tests
        return None
    if request.endpoint is None:  # unknown route -> let Flask answer 404
        return None
    if request.method not in ('POST', 'PUT', 'PATCH', 'DELETE') or request.endpoint in CSRF_EXEMPT_ENDPOINTS:
        return None
    sent = request.headers.get('X-CSRFToken') or request.form.get('csrf_token') or ''
    expected = session.get('_csrf', '')
    if expected and hmac.compare_digest(sent, expected):
        return None
    if request.headers.get('X-CSRFToken') is not None or request.is_json or not request.form:
        return jsonify(status='error', error='Security token missing or expired - reload the page and try again.'), 400
    flash('Your session expired - please try again.', 'danger')
    return redirect(request.path)

#---------------------------------------------------------------------------------------------------LOGIN AND MODELS--------------------------------------------------------------------------------------------------------------------------------
# One dedicated user per installation: /register works only until the first account exists.
MIN_PASSWORD_LENGTH = 8
LOCKOUT_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
_failed_logins = {}  # username -> (failure count, time of first failure)


# Email/text model: TF-IDF + Logistic Regression, trained by backend/email_model/train_email_model.py.
# (The old Keras LSTM text_model.h5 + tokenizer.pickle were a mismatched pair and are no longer used;
#  url_detector.pkl contained only a vectorizer and was never used.)
email_model = None
url_model = None   # lexical URL model (backend/url_model/train_url_model.py)


def load_models():
    global email_model, url_model
    email_model = email_analysis.load_email_model()
    try:
        url_model = url_checks.load_url_model()
    except (OSError, ValueError) as e:
        url_model = None
        print(f"WARNING: URL model not loaded ({e}) - link checks will use the trusted-site list only.")
    return email_model

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to continue.'
login_manager.login_message_category = 'danger'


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


def registration_open():
    return storage.user_count() == 0


@app.route('/register', methods=['GET', 'POST'])
def register():
    if not registration_open():
        flash('This SentinelGuard installation already has its user. Please log in.', 'danger')
        return redirect(url_for('login'))
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''
        confirm = request.form.get('confirm_password')
        if not re.fullmatch(r'[A-Za-z0-9_.@-]{3,64}', username):
            flash('Username must be 3-64 characters (letters, digits, _ . @ -).', 'danger')
            return redirect(url_for('register'))
        if len(password) < MIN_PASSWORD_LENGTH:
            flash(f'Password must be at least {MIN_PASSWORD_LENGTH} characters.', 'danger')
            return redirect(url_for('register'))
        if confirm is not None and confirm != password:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('register'))
        if not storage.create_user(username, generate_password_hash(password)):
            flash('Username already exists!', 'danger')
            return redirect(url_for('register'))
        flash('Account created - you can log in now.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


def _is_locked(username):
    count, first = _failed_logins.get(username, (0, 0))
    if count >= LOCKOUT_ATTEMPTS and time.time() - first < LOCKOUT_SECONDS:
        return True
    if time.time() - first >= LOCKOUT_SECONDS:
        _failed_logins.pop(username, None)
    return False


def _safe_next(target):
    """Only allow redirects to paths on this site (prevents open redirects)."""
    if target and target.startswith('/') and not target.startswith('//') and not urlparse(target).netloc:
        return target
    return url_for('index')


@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated and request.method == 'GET':
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''

        if _is_locked(username):
            flash(f'Too many failed attempts. Try again in {LOCKOUT_SECONDS // 60} minutes.', 'danger')
            return render_template('login.html', registration_open=registration_open())

        user = load_user(username)
        if user and check_password_hash(user.password_hash, password):
            _failed_logins.pop(username, None)
            session.clear()           # fresh session on login (prevents session fixation)
            login_user(user)
            return redirect(_safe_next(request.args.get('next')))

        count, first = _failed_logins.get(username, (0, time.time()))
        _failed_logins[username] = (count + 1, first)
        flash('Invalid username or password', 'danger')

    return render_template('login.html', registration_open=registration_open())


@app.route('/logout')
def logout():
    logout_user()
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))


@app.route('/favicon.ico')
def favicon():
    return app.send_static_file('sentinelguard_logo.png')


@app.route('/index')
@login_required
def index():
    accounts = {a['provider']: a for a in storage.list_mail_accounts()}
    last = storage.list_traffic(1)
    extension = {'paired': storage.get_setting(EXTENSION_TOKEN_SETTING) is not None,
                 'last_seen': last[0].get('timestamp') if last else None}
    return render_template('index.html', accounts=accounts, providers=mail_providers.PROVIDERS, extension=extension)

#---------------------------------------------------------------------------------------------------MAIL ACCOUNTS--------------------------------------------------------------------------------------------------------------------------------
# OAuth tokens are stored in the local database (storage.mail_accounts), never in the browser cookie.

@app.route('/connect/<provider>')
@login_required
def connect_mail(provider):
    try:
        module = mail_providers.get(provider)
    except KeyError:
        flash('Unknown mail provider.', 'danger')
        return redirect(url_for('index'))
    if not module.is_configured():
        flash(f'{module.LABEL} is not set up on this installation (missing OAuth client file).', 'danger')
        return redirect(url_for('index'))
    if getattr(module, 'REQUIRES_LOCALHOST', False) and request.host.split(':')[0] != 'localhost':
        port = request.host.split(':')[1] if ':' in request.host else '5000'
        flash(f'{module.LABEL} only accepts sign-ins to "localhost". Open http://localhost:{port}/index, log in there, '
              f'and click Connect {module.LABEL} again.', 'danger')
        return redirect(url_for('index'))
    auth_url, state = module.authorization_url(url_for('oauth2callback', _external=True))
    session['oauth_state'] = state
    session['oauth_provider'] = provider
    return redirect(auth_url)


@app.route('/oauth2callback')
@login_required
def oauth2callback():
    state = session.pop('oauth_state', None)
    provider = session.pop('oauth_provider', None)
    if not state or not provider or request.args.get('state') != state:
        flash('Mailbox connection expired or was not started here. Please try again.', 'danger')
        return redirect(url_for('index'))
    module = mail_providers.get(provider)
    try:
        credentials = module.exchange_code(request.url, state, url_for('oauth2callback', _external=True))
        account = module.account_address(credentials)
    except Exception as e:
        print(f"{module.LABEL} authorisation failed: {e}")
        flash(f'Could not connect {module.LABEL}. Please try again.', 'danger')
        return redirect(url_for('index'))
    storage.save_mail_account(provider, account, credentials)
    flash(f'{module.LABEL} connected: {account}', 'success')
    try:
        fetch_emails_in_background(provider)
    except Exception as e:
        print(f"Initial {module.LABEL} fetch failed: {e}")
        flash('Connected, but fetching emails failed. Use "Refresh Emails" to retry.', 'danger')
    return redirect(url_for('index'))


@app.route('/disconnect/<provider>', methods=['POST'])
@login_required
def disconnect_mail(provider):
    try:
        module = mail_providers.get(provider)
    except KeyError:
        flash('Unknown mail provider.', 'danger')
        return redirect(url_for('index'))
    storage.delete_mail_account(provider)
    storage.clear_emails(provider)
    flash(f'{module.LABEL} disconnected and its stored emails removed from this computer.', 'success')
    return redirect(url_for('index'))

#---------------------------------------------------------------------------------------------------KEMAIL MODELS--------------------------------------------------------------------------------------------------------------------------------

def fetch_emails_in_background(provider='gmail'):
    """
    Fetch recent emails from one connected mailbox, analyse them, and store the results locally.
    Returns the number of emails processed; raises RuntimeError if that mailbox is not connected.
    """
    module = mail_providers.get(provider)
    account = storage.get_mail_account(provider)
    if not account:
        raise RuntimeError(f"{module.LABEL} is not connected - use 'Connect {module.LABEL}' on the dashboard.")

    messages, refreshed = module.fetch_recent(account['credentials'], limit=20)
    if refreshed != account['credentials']:
        storage.save_mail_account(provider, account['account'], refreshed)  # keep renewed tokens

    storage.clear_emails(provider)  # keep only the latest batch per mailbox
    processed = 0
    for message in messages:
        try:
            store_email_analysis(analyze_email(message))
            processed += 1
        except Exception as e:
            print(f"Error processing email ID {message.get('id', 'Unknown')}: {e}")

    print(f"{module.LABEL}: {processed} emails processed and stored.")
    return processed

def analyze_email(email_data):
    """Combine three independent signals (no fabricated values):
    1. content model  - does the text read like spam/phishing?
    2. sender checks  - SPF/DKIM/DMARC, display-name spoofing, known-bad senders
    3. link checks    - URL model + trusted-site list on every link in the email

    Phishing imitates genuine account notifications, so the content model alone also fires on real
    ones. A content alarm is therefore weighed against whether the sender is VERIFIED (DMARC pass)
    and whether the links stay on the sender's own organisation's domain.
    """
    text = email_analysis.model_input(email_data.get('subject'), email_data.get('_body') or email_data.get('snippet'))
    probability = email_analysis.spam_probability(email_model, text)
    header_result = email_analysis.analyze_headers(email_data.get('_headers', {}),
                                                   storage.recent_phishing_metadata(5000))
    links = email_data.get('_links') or []
    link_results = url_checks.assess_urls(url_model, links)
    bad_links = [r for r in link_results if r['verdict'] == 'malicious']
    sender_org = header_result.get('sender_org', '')
    foreign_links = [r['url'] for r in link_results
                     if url_checks.registrable_domain(url_checks.hostname(r['url'])) != sender_org and r['verdict'] != 'trusted']

    content_flag = probability >= email_analysis.SPAM_THRESHOLD
    verified = header_result.get('sender_verified', False)
    reasons = []
    # A look-alike domain (paypal-secure-verify.com) can pass DMARC for itself: check the sender's domain too.
    from_domain = header_result.get('from_domain')
    if from_domain:
        sender_check = url_checks.assess_urls(url_model, [f"http://{from_domain}/"])[0]
        if sender_check['verdict'] == 'malicious':
            verified = False
            bad_links = bad_links + [dict(sender_check, url=f"sender domain {from_domain}")]
    if content_flag:
        words = email_analysis.top_terms(email_model, text)
        reasons.append(f"Content model: {probability:.0%} likely spam/phishing"
                       + (" (words such as: " + ", ".join(words) + ")" if words else ""))
    if header_result['verdict'] != 'clean':
        reasons.extend(header_result['reasons'])
    for r in bad_links[:3]:
        reasons.append(f"Link looks malicious ({r['probability']:.0%}): {r['url'][:100]}")

    trusted_sender = verified and sender_org in url_checks.TRUSTED_DOMAINS
    if header_result['verdict'] == 'phishing' or bad_links:
        verdict = 'phishing'
    elif content_flag and not verified:
        verdict = 'phishing'
        reasons.append("Sender could not be verified (no DMARC pass)")
    elif content_flag and trusted_sender and not foreign_links:
        verdict = 'clean'
        reasons.append(f"Sender verified as {sender_org} (well-known) and links stay on its own/well-known sites - treated as genuine")
    elif content_flag:
        verdict = 'suspicious'
        reasons.append(f"Sender domain {sender_org} is verified, but it is not a well-known organisation"
                       if not trusted_sender else f"Sender {sender_org} is verified, but {len(foreign_links)} link(s) lead to other sites")
    elif header_result['verdict'] == 'suspicious':
        verdict = 'suspicious'
    else:
        verdict = 'clean'

    email_data['spam_score'] = round(probability, 4)
    email_data['header_verdict'] = header_result['verdict']
    email_data['header_score'] = header_result['score']
    email_data['sender_verified'] = verified
    email_data['verdict'] = verdict
    email_data['links_checked'] = len(link_results)
    email_data['malicious_links'] = [r['url'][:200] for r in bad_links][:10]
    email_data['is_phishing'] = verdict != 'clean'
    email_data['reasons'] = reasons or ["No warning signs found"]
    email_data['_header_result'] = header_result
    return email_data


def store_email_analysis(analyzed_email):
    """Persist the analysed email, its header-analysis log row and (if flagged) an alert."""
    header_result = analyzed_email.pop('_header_result', {})
    analyzed_email.pop('_headers', None)
    analyzed_email.pop('_body', None)          # full body text is never stored
    analyzed_email.pop('_links', None)         # only the malicious ones are kept (malicious_links)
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
            "status": "Phishing" if analyzed_email.get('verdict') == 'phishing' else "Suspicious",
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
        link_results = url_checks.assess_urls(url_model, url_checks.extract_links(input_data, limit=20))
        bad_links = [r for r in link_results if r['verdict'] == 'malicious']
        is_phishing = phishing_prob >= email_analysis.SPAM_THRESHOLD or bool(bad_links)
        return render_template('manual_check.html', phishing_prob=phishing_prob, is_phishing=is_phishing,
                               input_data=input_data, link_results=link_results,
                               words=email_analysis.top_terms(email_model, input_data))

    return render_template('manual_check.html')


#---------------------------------------------------------------------------------------------------BROWSER EXTENSION API--------------------------------------------------------------------------------------------------------------------------------
# The extension authenticates with a pairing token (Authorization: Bearer <token>), created on the
# dashboard's "Pair browser extension" page. Only a SHA-256 hash of the token is stored. These
# endpoints use no cookies, so they are not exposed to CSRF and are exempt from the CSRF check.
EXTENSION_TOKEN_SETTING = 'extension_token_sha256'
MAX_EVENTS_PER_BATCH = 500
MAX_URL_LENGTH = 2048


def _token_hash(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def api_token_required(view):
    from functools import wraps

    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get('Authorization', '')
        stored = storage.get_setting(EXTENSION_TOKEN_SETTING)
        token = header[7:].strip() if header.startswith('Bearer ') else ''
        if not stored or not token or not hmac.compare_digest(_token_hash(token), stored):
            return jsonify(status='error', error='Extension not paired or token invalid.'), 401
        return view(*args, **kwargs)
    return wrapper


def _clean_str(value, limit=256):
    return str(value)[:limit] if value is not None else ''


@app.route('/extension', methods=['GET', 'POST'])
@login_required
def extension_pairing():
    new_token = None
    if request.method == 'POST':
        if request.form.get('action') == 'unpair':
            storage.delete_setting(EXTENSION_TOKEN_SETTING)
            flash('Extension unpaired - it can no longer send data to this dashboard.', 'success')
            return redirect(url_for('extension_pairing'))
        new_token = secrets.token_urlsafe(32)
        storage.set_setting(EXTENSION_TOKEN_SETTING, _token_hash(new_token))  # replaces any older token
    return render_template('extension.html', new_token=new_token,
                           paired=storage.get_setting(EXTENSION_TOKEN_SETTING) is not None,
                           backend_url=request.host_url.rstrip('/'),
                           logged_requests=storage.traffic_count())


@app.route('/api/ping', methods=['GET'])
@api_token_required
def api_ping():
    return jsonify(status='ok', app='SentinelGuard'), 200


@app.route('/api/capture', methods=['POST'])
@api_token_required
def api_capture():
    """Batch of completed web requests from the extension (every URL is kept, locally)."""
    data = request.get_json(silent=True)
    events = data.get('events') if isinstance(data, dict) else None
    if not isinstance(events, list) or not events:
        return jsonify(status='error', error='Expected {"events": [...]}'), 400
    if len(events) > MAX_EVENTS_PER_BATCH:
        return jsonify(status='error', error=f'At most {MAX_EVENTS_PER_BATCH} events per request'), 413
    docs = []
    for ev in events:
        if not isinstance(ev, dict):
            continue
        url = _clean_str(ev.get('url'), MAX_URL_LENGTH)
        if not url.startswith(('http://', 'https://')):
            continue
        status = ev.get('status')
        docs.append({
            'url': url,
            'method': _clean_str(ev.get('method') or 'GET', 10),
            'type': _clean_str(ev.get('type'), 32),
            'status_code': status if isinstance(status, int) else None,
            'destination_ip': _clean_str(ev.get('ip'), 64),
            'initiator': _clean_str(ev.get('initiator'), 512),
            'from_cache': bool(ev.get('fromCache')),
            'timestamp': _clean_str(ev.get('timestamp'), 40),
        })
    pages = [d for d in docs if d['type'] in ('main_frame', 'sub_frame')]
    for doc, result in zip(pages, url_checks.assess_urls(url_model, [d['url'] for d in pages])):
        doc['url_verdict'] = result['verdict']
        doc['url_probability'] = round(result['probability'], 4) if result['probability'] is not None else None
        if result['verdict'] == 'malicious' and doc['type'] == 'main_frame':
            _alert_once_per_site(doc['url'], result)
    if docs:
        storage.add_traffic_many(docs)
    return jsonify(status='success', stored=len(docs)), 200


def _alert_once_per_site(url, result, title='Malicious-looking website visited', status='Suspicious', description=None):
    """Raise at most one alert of each kind per website per day (no flood when a page is revisited)."""
    site = url_checks.registrable_domain(url_checks.hostname(url))
    today = datetime.datetime.now().strftime('%Y-%m-%d')
    for alert in storage.recent_alerts(200):
        if alert.get('site') == site and alert.get('title') == title and str(alert.get('date', '')).startswith(today):
            return
    storage.add_alert({
        'title': title,
        'description': description or f"URL model: {result['reason']} - {url[:200]}",
        'date': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'status': status,
        'url': url,
        'site': site,
    })


@app.route('/api/page_verdict', methods=['POST'])
@api_token_required
def api_page_verdict():
    """Result of the extension's on-device phishing model for one page."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get('is_phishing'), bool):
        return jsonify(status='error', error='Expected url and is_phishing'), 400
    url = _clean_str(data.get('url'), MAX_URL_LENGTH)
    if not url.startswith(('http://', 'https://')):
        return jsonify(status='error', error='Invalid url'), 400
    features = data.get('features') if isinstance(data.get('features'), dict) else {}
    features = {_clean_str(k, 64): _clean_str(v, 4) for k, v in list(features.items())[:40]}
    percent = data.get('legitimate_percent')
    doc = {
        'url': url,
        'is_phishing': data['is_phishing'],
        'legitimate_percent': percent if isinstance(percent, (int, float)) else None,
        'features': features,
        'checked_at': _clean_str(data.get('checked_at'), 40),
    }
    storage.add_page_verdict(doc)
    if doc['is_phishing']:
        _alert_once_per_site(url, None, title='Phishing website warning', status='Phishing',
                             description=f'The browser extension flagged {url[:200]}')
    return jsonify(status='success'), 200

#---------------------------------------------------------------------------------------------------URL LOGS--------------------------------------------------------------------------------------------------------------------------------

def _with_verdicts(rows):
    verdicts = storage.verdicts_for_urls([r.get('url') for r in rows if r.get('url')])
    for r in rows:
        v = verdicts.get(r.get('url'))
        if v is not None:
            r['is_phishing'] = v['is_phishing']
    return rows


@app.route('/url_logs', methods=['GET'])
@login_required
def url_logs():
    try:
        urls = _with_verdicts(storage.list_traffic(1000))  # newest 1000 requests
        return render_template('url_logs.html', urls=urls)
    except Exception as e:
        print(f"Error retrieving URL logs: {e}")
        return jsonify(status='error', message='Could not load URL logs'), 500


@app.route('/live_traffic')
@login_required
def live_traffic():
    try:
        return jsonify(live_traffic_data=_with_verdicts(storage.list_traffic(50))), 200
    except Exception as e:
        print(f"Error retrieving live traffic: {e}")
        return jsonify(status='error', message='Could not load live traffic'), 500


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
    import time
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400
    if not VIRUSTOTAL_API_KEY:
        return jsonify({"error": "VirusTotal API key is not configured on the server"}), 503

    # The file is handled in memory only (max 32 MB, see MAX_CONTENT_LENGTH): it is never written to disk.
    # (Writing it would also fail on PCs whose antivirus quarantines malware the moment it is saved.)
    safe_name = secure_filename(file.filename) or "upload.bin"
    try:
        content = file.read()
        file_hash = hashlib.sha256(content).hexdigest()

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
        files = {"file": (safe_name, content, "application/octet-stream")}
        upload_response = requests.post(VIRUSTOTAL_UPLOAD_URL, files=files, headers=headers, timeout=HTTP_TIMEOUT)
        if upload_response.status_code == 429:
            return jsonify({"error": "VirusTotal rate limit reached (free key: 4 requests per minute). Try again shortly."}), 429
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
        app.logger.warning("VirusTotal request failed: %s", e)
        return jsonify({"error": "Could not reach VirusTotal"}), 502
    except Exception:
        app.logger.exception("Error during file analysis")
        return jsonify({"error": "File analysis failed"}), 500


@app.route('/check_hash', methods=['POST'])
@login_required
def check_hash():
    """Look up a file hash (MD5, SHA-1 or SHA-256) on VirusTotal - no file needed."""
    body = request.get_json(silent=True) or {}
    file_hash = str(body.get('hash', '') if isinstance(body, dict) else '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}', file_hash):
        return jsonify({"error": "Enter an MD5 (32), SHA-1 (40) or SHA-256 (64) hexadecimal hash."}), 400
    if len(file_hash) == 64:
        cached = storage.get_file_scan(file_hash)
        if cached:
            d = cached["details"]
            return jsonify(_scan_response("cache", file_hash, cached["analysis_id"], d.get("stats"), d.get("meta"))), 200
    if not VIRUSTOTAL_API_KEY:
        return jsonify({"error": "VirusTotal API key is not configured on the server"}), 503
    try:
        lookup = requests.get(f"{VIRUSTOTAL_FILE_LOOKUP_URL}{file_hash}",
                              headers={"accept": "application/json", "x-apikey": VIRUSTOTAL_API_KEY}, timeout=HTTP_TIMEOUT)
    except requests.RequestException as e:
        print(f"VirusTotal request failed: {e}")
        return jsonify({"error": "Could not reach VirusTotal"}), 502
    if lookup.status_code == 404:
        return jsonify({"error": "VirusTotal has never seen a file with this hash. Upload the file to scan it."}), 404
    if lookup.status_code == 429:
        return jsonify({"error": "VirusTotal rate limit reached (free key: 4 lookups per minute). Try again shortly."}), 429
    if lookup.status_code != 200:
        return jsonify({"error": f"VirusTotal answered with HTTP {lookup.status_code}"}), 502
    attributes = lookup.json().get('data', {}).get('attributes', {})
    stats = attributes.get('last_analysis_stats', {})
    meta = {k: attributes.get(k) for k in ('md5', 'sha1', 'sha256')}
    meta['name'] = attributes.get('meaningful_name')
    sha256 = meta.get('sha256') or file_hash
    result = _scan_response("virustotal_lookup", sha256, sha256, stats, meta)
    storage.save_file_scan(sha256, sha256, result["data"]["result"], result["details"])
    return jsonify(result), 200


def _url_response(source, url, analysis_id, stats, local):
    out = _scan_response(source, None, analysis_id, stats, {"url": url})
    out["data"]["url"] = url
    out["local_model"] = local
    return out


# URL Analysis Route
@app.route('/url_analysis', methods=['POST'])
@login_required
def url_analysis():
    """Check a URL: local URL model immediately + VirusTotal (existing report first, new scan if unknown)."""
    import base64
    import time
    body = request.get_json(silent=True) or {}
    url = (body.get("url") if isinstance(body, dict) else None) or ""
    url = url.strip() if isinstance(url, str) else ""
    if not url or len(url) > 2048:
        return jsonify({"error": "A URL (max 2048 characters) is required"}), 400
    if not re.match(r'(?i)^[a-z][a-z0-9+.-]*://', url):
        url = "http://" + url
    local = url_checks.assess_urls(url_model, [url])[0]
    if not VIRUSTOTAL_API_KEY:
        return jsonify({"error": "VirusTotal API key is not configured on the server", "local_model": local}), 503

    headers = {"accept": "application/json", "x-apikey": VIRUSTOTAL_API_KEY}
    try:
        # 1) Existing report (instant) - VirusTotal identifies URLs by unpadded base64url.
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        report = requests.get(f"{VIRUSTOTAL_URL_SCAN_ENDPOINT}/{url_id}", headers=headers, timeout=HTTP_TIMEOUT)
        if report.status_code == 200:
            attributes = report.json().get("data", {}).get("attributes", {})
            if attributes.get("last_analysis_stats"):
                return jsonify(_url_response("virustotal_report", url, url_id, attributes["last_analysis_stats"], local)), 200
        if report.status_code == 429:
            return jsonify({"error": "VirusTotal rate limit reached (free key: 4 lookups per minute). Try again shortly.",
                            "local_model": local}), 429

        # 2) Unknown URL: submit it and poll (max ~60 s)
        response = requests.post(VIRUSTOTAL_URL_SCAN_ENDPOINT, headers=headers, data={"url": url}, timeout=HTTP_TIMEOUT)
        if response.status_code != 200:
            return jsonify({"error": f"VirusTotal refused the URL (HTTP {response.status_code})", "local_model": local}), 502
        analysis_id = response.json().get('data', {}).get('id')
        if not analysis_id:
            return jsonify({"error": "Failed to get analysis ID from VirusTotal", "local_model": local}), 502
        for _ in range(12):
            result = requests.get(f"{VIRUSTOTAL_ANALYSIS_URL}{analysis_id}", headers=headers, timeout=HTTP_TIMEOUT)
            if result.status_code == 200:
                attributes = result.json().get("data", {}).get("attributes", {})
                if attributes.get("status") == "completed":
                    return jsonify(_url_response("virustotal", url, analysis_id, attributes.get("stats", {}), local)), 200
            time.sleep(5)
        return jsonify({"status": "pending", "analysis_id": analysis_id, "local_model": local,
                        "error": "VirusTotal is still scanning this URL - try again in a minute."}), 202
    except requests.RequestException as e:
        print(f"VirusTotal request failed: {e}")
        return jsonify({"error": "Could not reach VirusTotal", "local_model": local}), 502

@app.route('/refresh_emails', methods=['POST'])
@login_required
def refresh_emails():
    connected = [a['provider'] for a in storage.list_mail_accounts()]
    if not connected:
        return jsonify({'status': 'error',
                        'message': 'No mailbox connected - use "Connect Gmail" or "Connect Outlook" on the dashboard first.'}), 401
    total, failed = 0, []
    for provider in connected:
        try:
            total += fetch_emails_in_background(provider)
        except Exception as e:
            print(f"Refresh failed for {provider}: {e}")
            failed.append(mail_providers.get(provider).LABEL)
    if failed and total == 0:
        return jsonify({'status': 'error', 'message': 'Could not fetch emails from ' + ', '.join(failed) + '.'}), 502
    flagged = sum(1 for e in storage.list_emails() if e.get('is_phishing'))
    message = f'Checked {total} emails: {flagged} flagged as suspicious.'
    if failed:
        message += ' (Could not reach: ' + ', '.join(failed) + ')'
    return jsonify({'status': 'success', 'message': message}), 200


# Models load once, when the app starts (works with "python app.py" and "flask run").
load_models()

if __name__ == '__main__':
    # Debug mode is OFF unless FLASK_DEBUG=1 is set in flask/.env (never enable it on a shared network).
    debug_mode = os.getenv('FLASK_DEBUG', '0') == '1'
    # Bound to localhost only: the dashboard and API are not reachable from other machines.
    app.run(host='127.0.0.1', port=int(os.getenv('PORT', '5000')), debug=debug_mode, use_reloader=False)
